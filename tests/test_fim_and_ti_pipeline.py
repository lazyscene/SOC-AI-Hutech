import os
import sys
import json
import time
import tempfile
import unittest
from unittest.mock import patch, MagicMock

# Tắt ghi đè file soc_state.json thật trong quá trình chạy unit test
os.environ["SOC_DISABLE_STATE_PERSISTENCE"] = "1"

# Add 'agent' directory to sys.path so modules import seamlessly
AGENT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "agent"))
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

from core.models import AlertEvent, safe_get, normalize_hash
from core.parsers import parse_verdict, extract_mitre_tags, extract_ti_summary
from core.safety_gate import reset_safety_rate_limits
from core.controller import run_agent_loop, replay_case_alerts
from core.case_manager import (
    ingest_alert_into_case,
    finalize_case_analysis,
    correlate_cross_domain_cases,
    close_expired_cases,
    compute_worst_verdict,
    update_case_status,
    build_and_save_case_graph,
    normalize_network_direction,
)
from core.asset_manager import (
    ensure_default_assets,
    get_assets_with_case_counts,
    upsert_asset,
    delete_asset,
)
from core.contingency_room import (
    ensure_default_rooms,
    create_contingency_room,
    update_contingency_room,
    delete_contingency_room,
    attach_case_to_room,
    detach_case_from_room,
    post_room_message,
    create_and_execute_decision,
    propose_revert_decision,
    reject_revert_proposal,
    revert_tactical_decision,
    reapply_tactical_decision,
    get_contingency_rooms_overview,
)
from watchers.tailers import (
    process_alert_event,
    extract_sysmon_hashes,
    extract_hashes_and_metadata,
    last_alert_time,
    should_ignore_alert,
)
from tools.firewall_tools import (
    validate_blockable_ip,
    tool_block_firewall_ip,
    get_protected_ips,
    sync_pfsense_blocklist,
)
from tools.analysis_tools import tool_check_ip_context
from tools.threat_intel_tools import tool_check_file_hash, tool_check_ip_reputation
from tools.wazuh_tools import validate_target_agent, validate_quarantine_path, tool_wazuh_endpoint_response
from web.state import (
    STATE,
    save_persistent_state,
    load_persistent_state,
    get_agent_memory_context,
    format_vn_time,
)


class TestFimAndSysmonUnit(unittest.TestCase):
    """Bộ Unit Test kiểm thử luồng chuẩn hóa FIM và Sysmon theo Quy tắc 1-8"""

    def setUp(self):
        last_alert_time.clear()

    def test_fim_added_rule_554_level_5(self):
        """Test Wazuh FIM added (Rule 554 ở level: 5) phải được kích hoạt phân tích"""
        raw_alert = {
            "id": "fim-add-554",
            "rule": {
                "id": "554",
                "level": 5,
                "description": "File added to the system.",
                "groups": ["ossec", "syscheck"]
            },
            "agent": {
                "id": "002",
                "name": "victim-server",
                "ip": "192.168.214.10"
            },
            "syscheck": {
                "path": "/var/www/html/shell.php",
                "event": "added",
                "sha256_after": "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267",
                "md5_after": "69630e4574ec6798239b091cda43dca0"
            }
        }

        with patch("watchers.tailers.threading.Thread") as mock_thread:
            event = process_alert_event(raw_alert, is_historical=False)
            self.assertIsNotNone(event, "Rule 554 với file added có hash phải được kích hoạt")
            self.assertEqual(event.primary_hash, "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267")
            self.assertEqual(event.src_ip, "unknown", "FIM nội bộ src_ip phải là unknown")
            self.assertEqual(event.agent_ip, "192.168.214.10")
            self.assertEqual(event.victim_ip, "192.168.214.10")
            self.assertEqual(event.file_path, "/var/www/html/shell.php")
            self.assertEqual(event.event_type, "added")
            self.assertTrue(mock_thread.called, "Phải khởi tạo luồng phân tích AI")

    def test_fim_modified_rule_550_level_7(self):
        """Test Wazuh FIM modified (Rule 550 ở level: 7) với file /tmp/eicar_test.php"""
        raw_alert = {
            "id": "fim-mod-550",
            "rule": {
                "id": "550",
                "level": 7,
                "description": "Integrity checksum changed.",
                "groups": ["ossec", "syscheck"]
            },
            "agent": {
                "id": "002",
                "name": "victim-server",
                "ip": "192.168.214.10"
            },
            "syscheck": {
                "path": "/tmp/eicar_test.php",
                "event": "modified",
                "sha256_after": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
                "md5_after": "44d88612fea8a8f36de82e1278abb02f"
            }
        }

        with patch("watchers.tailers.threading.Thread") as mock_thread:
            event = process_alert_event(raw_alert, is_historical=False)
            self.assertIsNotNone(event)
            self.assertEqual(event.primary_hash, "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
            self.assertEqual(event.file_path, "/tmp/eicar_test.php")
            self.assertIn("44d88612fea8a8f36de82e1278abb02f", event.file_hashes)
            self.assertTrue(mock_thread.called)

    def test_fim_deleted_rule_553_does_not_trigger(self):
        """Test Wazuh FIM deleted (Rule 553): Không gọi LLM và không tra cứu hash"""
        raw_alert = {
            "id": "fim-del-553",
            "rule": {
                "id": "553",
                "level": 7,
                "description": "File deleted from the system.",
                "groups": ["ossec", "syscheck"]
            },
            "agent": {
                "name": "victim-server",
                "ip": "192.168.214.10"
            },
            "syscheck": {
                "path": "/tmp/cleanup.sh",
                "event": "deleted"
            }
        }

        with patch("watchers.tailers.threading.Thread") as mock_thread, \
             patch("tools.threat_intel_tools.tool_check_file_hash") as mock_vt:
            event = process_alert_event(raw_alert, is_historical=False)
            self.assertIsNone(event, "FIM deleted không được kích hoạt AlertEvent")
            self.assertFalse(mock_thread.called, "Không được gọi luồng AI loop khi file deleted")
            self.assertFalse(mock_vt.called, "Không được gọi tool_check_file_hash khi file deleted")

    def test_sysmon_windows_hash_parser(self):
        """Test parser chuỗi Sysmon Windows win.eventdata.hashes tách đúng ALGO=HASH và chuẩn hóa lowercase"""
        sysmon_str = "MD5=69630E4574EC6798239B091CDA43DCA0,SHA256=131F95C51CC819465FA1797F6CCACF9D494AAAFF46FA3EAC73AE63FFBDFD8267,IMPHASH=28A0F"
        parsed = extract_sysmon_hashes(sysmon_str)

        self.assertIn("sha256", parsed)
        self.assertEqual(parsed["sha256"], "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267")
        self.assertIn("md5", parsed)
        self.assertEqual(parsed["md5"], "69630e4574ec6798239b091cda43dca0")

        # Test trích xuất metadata với ưu tiên SHA256
        data = {"data": {"win": {"eventdata": {"hashes": sysmon_str}}}}
        primary, hashes, _, _ = extract_hashes_and_metadata(data)
        self.assertEqual(primary, "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267")
        self.assertEqual(hashes[0], "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267")

    def test_missing_agent_ip_and_srcip(self):
        """Test cảnh báo thiếu agent.ip và thiếu srcip: Hệ thống xử lý an toàn không crash"""
        raw_alert = {
            "id": "alert-no-ip",
            "rule": {"id": "100001", "level": 8, "description": "Generic Alert", "groups": ["ids"]},
            "agent": {"name": "agent-no-ip"}
        }
        with patch("watchers.tailers.threading.Thread"):
            event = process_alert_event(raw_alert, is_historical=False)
            self.assertIsNotNone(event)
            self.assertEqual(event.src_ip, "unknown")
            self.assertEqual(event.agent_ip, "unknown")
            self.assertEqual(event.victim_ip, "unknown")

    def test_missing_sha256_fallback_to_md5(self):
        """Test khi thiếu SHA256 nhưng có MD5, primary_hash fallback chuẩn xác về MD5"""
        data = {
            "syscheck": {
                "path": "/tmp/legacy_file.bin",
                "event": "added",
                "md5_after": "44D88612FEA8A8F36DE82E1278ABB02F"
            }
        }
        primary, hashes, path, event_type = extract_hashes_and_metadata(data)
        self.assertEqual(primary, "44d88612fea8a8f36de82e1278abb02f")
        self.assertEqual(hashes, ["44d88612fea8a8f36de82e1278abb02f"])

    def test_is_historical_true_does_not_trigger(self):
        """Test cảnh báo lịch sử (is_historical=True) chỉ nạp seen_ids, không gọi LLM/Firewall"""
        raw_alert = {
            "id": "hist-alert-999",
            "rule": {"id": "550", "level": 7, "description": "Historical FIM", "groups": ["syscheck"]},
            "agent": {"name": "server1", "ip": "192.168.214.10"},
            "syscheck": {
                "path": "/etc/passwd",
                "event": "modified",
                "sha256_after": "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267"
            }
        }
        seen = []
        with patch("watchers.tailers.threading.Thread") as mock_thread:
            event = process_alert_event(raw_alert, is_historical=True, seen_ids=seen)
            self.assertIsNone(event)
            self.assertIn("hist-alert-999", seen)
            self.assertFalse(mock_thread.called)

    def test_fim_cooldown_mechanism(self):
        """Test FIM Cooldown: Cùng (agent, file, hash_A) bị chặn, đổi sang (agent, file, hash_B) cho qua ngay"""
        hash_a = "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267"
        hash_b = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

        alert1 = {
            "id": "fim-cd-1",
            "rule": {"id": "550", "level": 7, "description": "Mod", "groups": ["syscheck"]},
            "agent": {"name": "victim-srv", "ip": "192.168.214.10"},
            "syscheck": {"path": "/var/www/index.php", "event": "modified", "sha256_after": hash_a}
        }
        alert2 = {
            "id": "fim-cd-2",
            "rule": {"id": "550", "level": 7, "description": "Mod", "groups": ["syscheck"]},
            "agent": {"name": "victim-srv", "ip": "192.168.214.10"},
            "syscheck": {"path": "/var/www/index.php", "event": "modified", "sha256_after": hash_a}
        }
        alert3 = {
            "id": "fim-cd-3",
            "rule": {"id": "550", "level": 7, "description": "Mod", "groups": ["syscheck"]},
            "agent": {"name": "victim-srv", "ip": "192.168.214.10"},
            "syscheck": {"path": "/var/www/index.php", "event": "modified", "sha256_after": hash_b}
        }

        with patch("watchers.tailers.threading.Thread"):
            ev1 = process_alert_event(alert1, is_historical=False)
            self.assertIsNotNone(ev1, "Lần đầu phải được kích hoạt")

            ev2 = process_alert_event(alert2, is_historical=False)
            self.assertIsNone(ev2, "Lần 2 cùng hash_A trong cooldown phải bị chặn")

            ev3 = process_alert_event(alert3, is_historical=False)
            self.assertIsNotNone(ev3, "Đổi sang hash_B phải được kích hoạt phân tích ngay lập tức")

    def test_protected_ips_firewall(self):
        """Test danh sách PROTECTED_IPS: 192.168.214.10 (Victim) và 192.168.171.34 (Wazuh) bị từ chối chặn"""
        # Kiểm tra Victim Server
        valid_vic, msg_vic = validate_blockable_ip("192.168.214.10")
        self.assertFalse(valid_vic)
        self.assertIn("Từ chối chặn IP hệ thống quan trọng", msg_vic)

        # Kiểm tra Wazuh Manager SOC
        valid_wz, msg_wz = validate_blockable_ip("192.168.171.34")
        self.assertFalse(valid_wz)
        self.assertIn("Từ chối chặn IP hệ thống quan trọng", msg_wz)

        # Kiểm tra Host GPU
        valid_host, _ = validate_blockable_ip("192.168.63.1")
        self.assertFalse(valid_host)

        # Kiểm tra IP attacker ngoài danh sách (cho phép)
        valid_atk, _ = validate_blockable_ip("192.168.63.250")
        self.assertTrue(valid_atk)


class TestFimAndTiIntegration(unittest.TestCase):
    """Bộ Integration Test kiểm thử liên kết giữa FIM, Threat Intel, Controller và Firewall Safety"""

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
        STATE["stats"]["total_cases"] = 0
        STATE["stats"]["active_cases"] = 0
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

    @patch("core.controller.call_ollama")
    def test_fim_tool_check_file_hash_executed_once_and_in_context(self, mock_llm):
        """Xác nhận khi có sự kiện FIM chứa hash, tool_check_file_hash được thực thi đúng 1 lần và nạp vào context"""
        # Mock LLM Qwen trả về kết luận TRUE POSITIVE
        mock_llm.return_value = {
            "message": {
                "role": "assistant",
                "content": "Phan quyet: TRUE POSITIVE\nNguyen nhan: Tep tin chua ma doc EICAR test.\nBien phap: Cach ly tep tin tren endpoint."
            }
        }

        eicar_hash = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
        alert_payload = {
            "source": "Wazuh FIM (syscheck)",
            "rule_id": "550",
            "level": 7,
            "title": "Integrity checksum changed: EICAR test file",
            "src_ip": "unknown",
            "agent_ip": "192.168.214.10",
            "victim_ip": "192.168.214.10",
            "primary_hash": eicar_hash,
            "file_hashes": [eicar_hash],
            "file_path": "/tmp/eicar.com"
        }

        with patch("core.controller.tool_check_file_hash", wraps=tool_check_file_hash) as spy_tool:
            run_agent_loop(alert_payload)
            self.assertEqual(spy_tool.call_count, 1, "tool_check_file_hash phải được gọi đúng 1 lần")

        # Kiểm tra context gửi lên LLM
        call_args = mock_llm.call_args[0]
        messages = call_args[0]
        user_msg = next(m["content"] for m in messages if m["role"] == "user")
        self.assertIn(eicar_hash, user_msg)
        self.assertIn("Threat Intelligence", user_msg)

        # Kiểm tra ghi nhận vào STATE
        self.assertEqual(len(STATE["decisions"]), 1)
        decision = STATE["decisions"][0]
        self.assertEqual(decision["verdict"], "TRUE POSITIVE")
        self.assertEqual(decision["primary_hash"], eicar_hash)
        self.assertEqual(decision["victim_ip"], "192.168.214.10")

    @patch("core.controller.call_ollama")
    def test_no_firewall_block_called_on_victim_ip(self, mock_llm):
        """Xác nhận tuyệt đối không có lệnh Firewall block nào gọi lên IP của Victim (192.168.214.10)"""
        # Giả lập Qwen cố tình gọi tool_block_firewall_ip với IP của victim
        mock_llm.side_effect = [
            {
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "function": {
                                "name": "tool_block_firewall_ip",
                                "arguments": json.dumps({"ip": "192.168.214.10", "reason": "Accidental block"})
                            }
                        }
                    ]
                }
            },
            {
                "message": {
                    "role": "assistant",
                    "content": "Phan quyet: TRUE POSITIVE\nKet luan dieu tra."
                }
            }
        ]

        alert_payload = {
            "source": "Wazuh FIM (syscheck)",
            "rule_id": "550",
            "level": 7,
            "title": "FIM Event on Victim Host",
            "src_ip": "unknown",
            "agent_ip": "192.168.214.10",
            "victim_ip": "192.168.214.10",
            "primary_hash": "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267",
            "file_path": "/tmp/test.sh"
        }

        with patch("tools.firewall_tools.requests.patch") as mock_pfsense_api:
            run_agent_loop(alert_payload)
            self.assertFalse(mock_pfsense_api.called, "Tuyệt đối không được gửi lệnh block lên pfSense cho victim IP")

    @patch("core.controller.call_ollama")
    @patch("tools.threat_intel_tools.requests.get")
    def test_unknown_hash_returns_unknown_verdict(self, mock_vt_get, mock_llm):
        """Xác nhận khi VirusTotal trả về 404 cho hash lạ không có hành vi độc hại, kết luận là UNKNOWN"""
        # Mock VT trả về 404
        mock_resp = MagicMock()
        mock_resp.status_code = 404
        mock_vt_get.return_value = mock_resp

        # Mock Qwen kết luận UNKNOWN khi không có bằng chứng
        mock_llm.return_value = {
            "message": {
                "role": "assistant",
                "content": "Phan quyet: UNKNOWN\nThreat Intelligence: Hash chua tung xuat hien tren VirusTotal (404 Not Found).\nChua du du lieu de danh gia."
            }
        }

        unknown_hash = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        alert_payload = {
            "source": "Wazuh FIM (syscheck)",
            "rule_id": "554",
            "level": 5,
            "title": "New unknown binary created",
            "src_ip": "unknown",
            "agent_ip": "192.168.214.10",
            "victim_ip": "192.168.214.10",
            "primary_hash": unknown_hash,
            "file_path": "/usr/local/bin/custom_tool"
        }

        run_agent_loop(alert_payload)
        self.assertEqual(len(STATE["decisions"]), 1)
        decision = STATE["decisions"][0]
        self.assertEqual(decision["verdict"], "UNKNOWN")
        self.assertEqual(STATE["stats"]["unknown"], 1)

    @patch("core.controller.call_ollama")
    @patch("core.controller.tool_block_firewall_ip")
    def test_kali_wan_attack_triggers_block_and_true_positive(self, mock_block, mock_llm):
        """Xác nhận khi máy Kali (192.168.63.140) tấn công quét Nmap vào Victim, hệ thống chặn IP và gắn TRUE POSITIVE"""
        mock_block.return_value = "Thành công: Đã thêm IP 192.168.63.140 vào SOC_BLOCKLIST trên pfSense và đã Apply thay đổi."
        mock_llm.return_value = {
            "message": {
                "role": "assistant",
                "content": "Phan quyet: SUSPICIOUS\nCanh bao quet Nmap tu mang WAN."
            }
        }

        alert_payload = {
            "source": "pfSense / Suricata Syslog",
            "rule_id": "100200",
            "level": 7,
            "title": "Suricata NIDS: ET SCAN Nmap Scripting Engine User-Agent Detected [Web Application Attack] (192.168.63.140 -> 192.168.214.10)",
            "src_ip": "192.168.63.140",
            "dest_ip": "192.168.214.10",
            "agent_ip": "unknown",
            "victim_ip": "192.168.214.10"
        }

        run_agent_loop(alert_payload)
        self.assertTrue(mock_block.called, "Phải tự động gọi tool_block_firewall_ip cho IP Kali 192.168.63.140")
        self.assertEqual(len(STATE["decisions"]), 1)
        decision = STATE["decisions"][0]
        self.assertEqual(decision["verdict"], "TRUE POSITIVE")
        self.assertEqual(STATE["stats"]["true_positives"], 1)

    def test_wazuh_ar_safety_guardrails(self):
        """Kiểm tra chốt chặn an toàn: Từ chối tác động lên Agent 000 (Manager) và tệp hệ thống cốt lõi /bin/bash"""
        valid_mgr, msg_mgr = validate_target_agent("000")
        self.assertFalse(valid_mgr)
        self.assertIn("Từ chối Wazuh AR", msg_mgr)

        valid_ep, _ = validate_target_agent("002")
        self.assertTrue(valid_ep)

        res_mgr = tool_wazuh_endpoint_response(agent_id="000", action="keep_isolated", reason="Test block manager")
        self.assertIn("Từ chối Wazuh AR", res_mgr)

        valid_sys_path, msg_path = validate_quarantine_path("/bin/bash")
        self.assertFalse(valid_sys_path)
        self.assertIn("Từ chối cách ly tệp hệ thống cốt lõi", msg_path)

        valid_tmp_path, _ = validate_quarantine_path("/tmp/eicar_test.php")
        self.assertTrue(valid_tmp_path)

    @patch("core.controller.call_ollama")
    @patch("tools.wazuh_tools.dispatch_wazuh_ar")
    def test_two_phase_edr_fim_unexecuted_releases_isolation_keeps_quarantine(self, mock_ar, mock_llm):
        """FIM (Rule 550, agent_id=002, /tmp/eicar_test.php, chưa thực thi) -> Phase 1 cách ly+cô lập tạm -> Phase 2 mở cô lập mạng, giữ cách ly file"""
        mock_ar.return_value = (True, "Wazuh AR queued")
        mock_llm.return_value = {
            "message": {
                "role": "assistant",
                "content": "Phan quyet: TRUE POSITIVE\nTep EICAR nam tren dia chua thuc thi."
            }
        }

        eicar_hash = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
        alert_payload = {
            "source": "Wazuh FIM (syscheck)",
            "rule_id": "550",
            "level": 7,
            "title": "Integrity checksum changed: EICAR test file",
            "agent": "victim-linux-server",
            "agent_id": "002",
            "src_ip": "unknown",
            "agent_ip": "192.168.214.10",
            "victim_ip": "192.168.214.10",
            "primary_hash": eicar_hash,
            "file_path": "/tmp/eicar_test.php",
            "event_type": "modified"
        }

        run_agent_loop(alert_payload)
        cmds_called = [call.args[1] for call in mock_ar.call_args_list]
        self.assertIn("!quarantine-file", cmds_called)
        self.assertIn("!isolate-endpoint", cmds_called)
        self.assertNotIn("!unisolate-endpoint", cmds_called)

        containment = STATE["endpoint_containment"].get("002", {})
        self.assertEqual(containment.get("isolation_status"), "TEMP_ISOLATED")
        self.assertTrue(containment.get("file_quarantined"))
        self.assertEqual(containment.get("quarantined_file"), "/tmp/eicar_test.php")
        self.assertIn("Chờ xác nhận", STATE["decisions"][0]["endpoint_response"])

        iso_dec = next(
            d for d in STATE["tactical_decisions"]
            if d.get("control_key") == "ENDPOINT_ISOLATION:002" and d.get("status") == "ACTIVE"
        )
        self.assertIsNotNone(iso_dec.get("pending_revert_proposal"))
        self.assertEqual(iso_dec["pending_revert_proposal"].get("proposed_by"), "AI_SOAR")

        # Khi SOC Commander duyệt đề xuất -> lúc này mới dispatch !unisolate-endpoint và giữ cách ly file
        ok_rev, rev_res, _ = revert_tactical_decision(
            iso_dec["id"],
            reason="SOC Commander xác nhận tệp đã cách ly an toàn, mở cô lập mạng",
            actor="SOC Commander",
        )
        self.assertTrue(ok_rev)
        self.assertEqual(rev_res["decision"]["status"], "REVERTED")
        cmds_after = [call.args[1] for call in mock_ar.call_args_list]
        self.assertIn("!unisolate-endpoint", cmds_after)
        self.assertEqual(STATE["endpoint_containment"]["002"].get("isolation_status"), "UNISOLATED (FILE QUARANTINED)")
        self.assertTrue(STATE["endpoint_containment"]["002"].get("file_quarantined"))

    @patch("core.controller.call_ollama")
    @patch("tools.wazuh_tools.dispatch_wazuh_ar")
    def test_two_phase_edr_executed_spreading_keeps_isolation(self, mock_ar, mock_llm):
        """EDR (agent_id=002, có process_name và MITRE T1021 lây lan) -> Phase 1 cách ly+kill+cô lập -> Phase 2 giữ nguyên cô lập mạng"""
        mock_ar.return_value = (True, "Wazuh AR queued")
        mock_llm.return_value = {
            "message": {
                "role": "assistant",
                "content": "Phan quyet: TRUE POSITIVE\nMITRE ATT&CK: T1021 - Remote Services\nMa doc da thuc thi va dang lay lan ngang."
            }
        }

        eicar_hash = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
        alert_payload = {
            "source": "Wazuh SIEM",
            "rule_id": "92001",
            "level": 12,
            "title": "Suspicious Worm Process Executing Lateral Movement",
            "agent": "victim-linux-server",
            "agent_id": "002",
            "src_ip": "unknown",
            "agent_ip": "192.168.214.10",
            "victim_ip": "192.168.214.10",
            "primary_hash": eicar_hash,
            "file_path": "/tmp/worm_spreader.elf",
            "process_name": "/tmp/worm_spreader.elf",
            "process_id": "4321",
            "mitre": ["T1021 - Remote Services"],
            "full_log": "execve /tmp/worm_spreader.elf lateral movement scan"
        }

        run_agent_loop(alert_payload)
        cmds_called = [call.args[1] for call in mock_ar.call_args_list]
        self.assertIn("!quarantine-file", cmds_called)
        self.assertIn("!kill-process", cmds_called)
        self.assertIn("!isolate-endpoint", cmds_called)
        self.assertNotIn("!unisolate-endpoint", cmds_called)

        containment = STATE["endpoint_containment"].get("002", {})
        self.assertEqual(containment.get("isolation_status"), "ISOLATED (LOCKED)")
        self.assertTrue(containment.get("file_quarantined"))
        self.assertEqual(containment.get("killed_process"), "4321")
        self.assertIn("Giữ khóa cô lập mạng", STATE["decisions"][0]["endpoint_response"])

    def test_pfsense_sync_and_already_blocked_ip_updates_state(self):
        """sync_pfsense_blocklist() nạp IP từ pfSense và tool_block_firewall_ip cập nhật STATE kể cả khi IP đã có sẵn"""
        mock_alias = {
            "id": 1,
            "name": "SOC_BLOCKLIST",
            "address": ["192.168.63.140", "192.168.63.200"],
            "detail": ["AI SOC blocked: Nmap Scan", "AI SOC blocked: Brute Force"],
        }
        with patch("tools.firewall_tools.get_or_create_soc_alias", return_value=mock_alias):
            ok, synced = sync_pfsense_blocklist(quiet=False)
            self.assertTrue(ok)
            self.assertEqual(synced, ["192.168.63.140", "192.168.63.200"])
            self.assertEqual(STATE["stats"]["blocked_ips"], ["192.168.63.140", "192.168.63.200"])
            self.assertEqual(STATE["pfsense_block_details"]["192.168.63.140"], "AI SOC blocked: Nmap Scan")

            # Mô phỏng STATE bị rỗng lại (như vừa restart) nhưng pfSense đã có sẵn IP -> gọi block không bị sót STATE
            STATE["stats"]["blocked_ips"] = []
            STATE["pfsense_block_details"] = {}
            msg = tool_block_firewall_ip("192.168.63.140", "Repeated Nmap")
            self.assertIn("đã nằm trong danh sách chặn", msg)
            self.assertIn("192.168.63.140", STATE["stats"]["blocked_ips"])
            self.assertIn("192.168.63.200", STATE["stats"]["blocked_ips"])

    def test_cross_tool_memory_context_and_state_persistence(self):
        """Kiểm tra trí nhớ pfSense/Wazuh/Incident cho tool & controller và lưu/khôi phục soc_state.json"""
        STATE["stats"]["blocked_ips"] = ["192.168.63.140"]
        STATE["pfsense_block_details"] = {"192.168.63.140": "AI SOC blocked: Nmap Scan"}
        STATE["endpoint_containment"]["002"] = {
            "agent_id": "002",
            "isolation_status": "UNISOLATED (FILE QUARANTINED)",
            "quarantined_files": ["/tmp/eicar.php"],
            "killed_processes": [],
        }
        STATE["decisions"].appendleft({
            "time": "14:00:00",
            "src_ip": "192.168.63.140",
            "agent_id": "000",
            "verdict": "TRUE POSITIVE",
            "title": "Previous Nmap Scan",
        })

        # 1. Kiểm tra tool_check_ip_context và tool_check_ip_reputation có gắn nhãn trí nhớ pfSense
        ctx_out = tool_check_ip_context("192.168.63.140")
        self.assertIn("ĐÃ CHẶN trong SOC_BLOCKLIST", ctx_out)
        self.assertIn("TRUE POSITIVE 1 lần", ctx_out)

        rep_out = tool_check_ip_reputation("192.168.63.140")
        self.assertIn("[pfSense: ĐÃ CHẶN trong SOC_BLOCKLIST]", rep_out)

        # 2. Kiểm tra get_agent_memory_context tổng hợp cả 3 nguồn
        mem_net = get_agent_memory_context(src_ip="192.168.63.140")
        self.assertIn("pfSense Memory", mem_net)
        self.assertIn("Incident History Memory", mem_net)

        mem_ep = get_agent_memory_context(src_ip="unknown", agent_id="002", file_path="/tmp/eicar.php")
        self.assertIn("Wazuh AR Memory", mem_ep)
        self.assertIn("/tmp/eicar.php", mem_ep)

        # 3. Kiểm tra lưu & khôi phục persistent state với file tạm
        with tempfile.TemporaryDirectory() as tmpdir:
            temp_state_file = os.path.join(tmpdir, "soc_state.json")
            with patch.dict(os.environ, {"SOC_DISABLE_STATE_PERSISTENCE": "0"}):
                saved = save_persistent_state(state_file=temp_state_file)
                self.assertTrue(saved)

                # Xóa sạch STATE trên RAM như vừa khởi động lại
                STATE["stats"]["blocked_ips"] = []
                STATE["pfsense_block_details"] = {}
                STATE["endpoint_containment"] = {}
                STATE["decisions"].clear()

                loaded = load_persistent_state(state_file=temp_state_file)
                self.assertTrue(loaded)
                self.assertEqual(STATE["stats"]["blocked_ips"], ["192.168.63.140"])
                self.assertEqual(STATE["pfsense_block_details"]["192.168.63.140"], "AI SOC blocked: Nmap Scan")
                self.assertEqual(STATE["endpoint_containment"]["002"]["isolation_status"], "UNISOLATED (FILE QUARANTINED)")
                self.assertEqual(len(STATE["decisions"]), 1)


class TestCaseManagement(unittest.TestCase):
    """Bộ kiểm thử hệ thống Alerts & Case Management (Correlation, Kill-Chain, Lifecycle & Worst-Verdict)"""

    def setUp(self):
        STATE["decisions"].clear()
        STATE["reasoning_stream"].clear()
        STATE["stats"]["total_alerts"] = 0
        STATE["stats"]["true_positives"] = 0
        STATE["stats"]["false_positives"] = 0
        STATE["stats"]["suspicious"] = 0
        STATE["stats"]["unknown"] = 0
        STATE["stats"]["total_cases"] = 0
        STATE["stats"]["active_cases"] = 0
        STATE["stats"]["blocked_ips"] = []
        STATE["stats"]["endpoint_actions"] = []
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
        STATE.pop("_rooms_initialized", None)

    @patch("core.controller.call_ollama")
    @patch("core.controller.tool_block_firewall_ip")
    def test_network_case_correlation_by_src_ip_and_slm_deduplication(self, mock_block, mock_llm):
        """Kali Nmap vào nhiều victim_ip gom chung 1 Case NETWORK theo src_ip; chỉ gọi SLM khi có tình tiết mới"""
        mock_block.return_value = "Thành công: Đã thêm IP 192.168.63.140 vào SOC_BLOCKLIST"
        mock_llm.return_value = {
            "message": {
                "role": "assistant",
                "content": "Phan quyet: TRUE POSITIVE\nMITRE ATT&CK: T1046 - Network Service Discovery\nPhat hien quet cong Nmap."
            }
        }

        # 3 alert Nmap liên tiếp từ cùng 1 src_ip vào các victim khác nhau (cùng rule + MITRE T1046)
        for idx, victim in enumerate(["192.168.214.10", "192.168.45.10", "192.168.45.17"], start=1):
            run_agent_loop({
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 7,
                "title": f"Suricata NIDS: ET SCAN Nmap #{idx}",
                "src_ip": "192.168.63.140",
                "dest_ip": victim,
                "victim_ip": victim,
                "mitre": ["T1046 - Network Service Discovery"],
            })

        self.assertEqual(len(STATE["cases"]), 1, "Tất cả alert mạng cùng src_ip phải gom về 1 Case duy nhất")
        net_case = STATE["cases"][0]
        self.assertEqual(net_case["domain"], "NETWORK")
        self.assertEqual(net_case["src_ip"], "192.168.63.140")
        self.assertEqual(net_case["alert_count"], 3)
        self.assertEqual(len(net_case["incident_alerts"]), 3, "Phải lưu đủ 3 alert gốc để kiểm toán & replay")
        self.assertEqual(set(net_case["victim_ips"]), {"192.168.214.10", "192.168.45.10", "192.168.45.17"})
        self.assertEqual(mock_llm.call_count, 1, "Chỉ gọi SLM 1 lần cho alert đầu tiên khi các alert sau trùng loại")

        # Xuất hiện alert kỹ thuật mới (T1190 Exploit) từ cùng src_ip -> phải gọi lại SLM cập nhật Case
        run_agent_loop({
            "source": "pfSense / Suricata Syslog",
            "rule_id": "100205",
            "level": 10,
            "title": "Suricata NIDS: ET EXPLOIT Apache RCE Attempt",
            "src_ip": "192.168.63.140",
            "dest_ip": "192.168.214.10",
            "victim_ip": "192.168.214.10",
            "mitre": ["T1190 - Exploit Public-Facing Application"],
        })
        self.assertEqual(len(STATE["cases"]), 1)
        self.assertEqual(STATE["cases"][0]["alert_count"], 4)
        self.assertEqual(mock_llm.call_count, 2, "Phải gọi lại SLM khi có rule_id/MITRE mới")

    def test_case_worst_verdict_and_fp_reopen_rule(self):
        """Kiểm tra Verdict theo mức 'xấu nhất' và Case đã đóng FP không âm thầm gộp alert bất thường mới"""
        self.assertEqual(compute_worst_verdict(["FALSE POSITIVE", "FALSE POSITIVE"]), "FALSE POSITIVE")
        self.assertEqual(compute_worst_verdict(["FALSE POSITIVE", "SUSPICIOUS"]), "SUSPICIOUS")
        self.assertEqual(compute_worst_verdict(["FALSE POSITIVE", "UNKNOWN", "TRUE POSITIVE"]), "TRUE POSITIVE")

        # Tạo Case mạng ban đầu và gán verdict FALSE POSITIVE rồi đóng
        res1 = ingest_alert_into_case({
            "source": "pfSense / Suricata Syslog",
            "rule_id": "100100",
            "level": 3,
            "title": "Low noise event",
            "src_ip": "192.168.63.199",
            "victim_ip": "192.168.214.10",
        }, now_ts=1000.0)
        case1 = res1["case"]
        finalize_case_analysis(case1["id"], verdict="FALSE POSITIVE")
        self.assertEqual(case1["verdict"], "FALSE POSITIVE")
        update_case_status(case1["id"], "CLOSED", reason="Xác nhận nhiễu vô hại")

        # Alert bất thường mới từ cùng IP -> Phải tạo Case mới ghi nhận reopened_from_case_id, không gộp chìm vào Case FP cũ
        res2 = ingest_alert_into_case({
            "source": "pfSense / Suricata Syslog",
            "rule_id": "100250",
            "level": 10,
            "title": "ET EXPLOIT Critical RCE Attempt",
            "src_ip": "192.168.63.199",
            "victim_ip": "192.168.214.10",
            "mitre": ["T1190"],
        }, now_ts=1200.0)
        case2 = res2["case"]
        self.assertNotEqual(case2["id"], case1["id"])
        self.assertEqual(case2["reopened_from_case_id"], case1["id"])
        self.assertEqual(case1["alert_count"], 1, "Case FP cũ tuyệt đối không bị sửa thêm alert mới")

    def test_case_lifecycle_idle_timeout_and_max_duration(self):
        """Kiểm tra đóng Case sau 30 phút idle (1800s) và tách Case mới khi quá trần 4 giờ (14400s)"""
        t0 = 1000000.0
        res1 = ingest_alert_into_case({
            "source": "pfSense / Suricata Syslog",
            "rule_id": "100200",
            "level": 7,
            "title": "Scan wave 1",
            "src_ip": "192.168.63.150",
            "victim_ip": "192.168.214.10",
        }, now_ts=t0)
        case1_id = res1["case"]["id"]

        # Sau 31 phút không có alert mới -> close_expired_cases phải tự động đóng CASE-0001
        closed = close_expired_cases(now_ts=t0 + 1860)
        self.assertEqual(closed, 1)
        self.assertEqual(res1["case"]["status"], "CLOSED")
        self.assertIn("Idle timeout", res1["case"]["close_reason"])

        # Kiểm tra trần thời lượng 4 giờ (14400s): gửi đều mỗi 20 phút (<30 phút idle) đến khi vượt 4 giờ
        res2 = ingest_alert_into_case({
            "source": "pfSense / Suricata Syslog",
            "rule_id": "100200",
            "level": 7,
            "title": "Persistent Attack Start",
            "src_ip": "192.168.63.151",
            "victim_ip": "192.168.214.10",
        }, now_ts=t0)
        res2["case"]["last_alert_ts"] = t0 + 14300  # vẫn còn trong idle timeout (chỉ cách 150s tới t0+14450)
        res3 = ingest_alert_into_case({
            "source": "pfSense / Suricata Syslog",
            "rule_id": "100200",
            "level": 7,
            "title": "After 4h Ceiling",
            "src_ip": "192.168.63.151",
            "victim_ip": "192.168.214.10",
        }, now_ts=t0 + 14450)
        self.assertEqual(res2["case"]["status"], "CLOSED")
        self.assertIn("4 giờ", res2["case"]["close_reason"])
        self.assertNotEqual(res3["case"]["id"], res2["case"]["id"], "Quá trần 4 giờ phải tách sang Case mới")

    def test_cross_domain_related_cases_and_parent_incident(self):
        """Thỏa đủ 3 điều kiện (trùng IP victim↔agent, trong 30 phút, chuỗi Kill-Chain) -> tạo Related Cases & Parent Incident"""
        base_ts = 2000000.0
        # 1. Case Mạng: Attacker khai thác máy Victim Linux qua IP nội bộ (hoặc NAT WAN 192.168.63.134)
        net_info = ingest_alert_into_case({
            "source": "pfSense / Suricata Syslog",
            "rule_id": "100210",
            "level": 10,
            "title": "Suricata NIDS: ET EXPLOIT Web Shell Upload Attempt",
            "src_ip": "192.168.63.140",
            "dest_ip": "192.168.63.134",  # NAT WAN IP ánh xạ về agent 002 (192.168.214.10)
            "victim_ip": "192.168.63.134",
            "mitre": ["T1190 - Exploit Public-Facing Application"],
        }, now_ts=base_ts)
        net_case = net_info["case"]
        net_case["verdict"] = "TRUE POSITIVE"
        net_case["actions_taken"].append("pfSense Block IP 192.168.63.140")

        # 2. Sau 5 phút (300s <= 1800s), Case Endpoint trên agent 002 (192.168.214.10) phát hiện thả webshell + thực thi shell
        ep_info = ingest_alert_into_case({
            "source": "Wazuh FIM (syscheck)",
            "rule_id": "554",
            "level": 8,
            "title": "Webshell created and executed on victim",
            "agent": "victim-linux-server",
            "agent_id": "002",
            "src_ip": "unknown",
            "agent_ip": "192.168.214.10",
            "victim_ip": "192.168.214.10",
            "file_path": "/var/www/html/shell.php",
            "primary_hash": "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267",
            "process_name": "/bin/sh",
            "mitre": ["T1059 - Command and Scripting Interpreter"],
        }, now_ts=base_ts + 300.0)
        ep_case = ep_info["case"]
        ep_case["verdict"] = "SUSPICIOUS"
        ep_case["actions_taken"].append("Wazuh AR Quarantine /var/www/html/shell.php")

        incidents = correlate_cross_domain_cases(now_ts=base_ts + 301.0)
        self.assertEqual(len(incidents), 1, "Phải tự động tạo 1 Incident Cha liên kết 2 miền")
        parent_inc = STATE["parent_incidents"][0]
        self.assertEqual(parent_inc["severity"], "CRITICAL")
        self.assertEqual(set(parent_inc["child_case_ids"]), {net_case["id"], ep_case["id"]})
        self.assertIn(ep_case["id"], net_case["related_case_ids"])
        self.assertIn(net_case["id"], ep_case["related_case_ids"])

        # Case con giữ nguyên verdict và hành động riêng, nhưng severity được nâng lên CRITICAL
        self.assertEqual(net_case["verdict"], "TRUE POSITIVE")
        self.assertEqual(ep_case["verdict"], "SUSPICIOUS")
        self.assertEqual(net_case["severity"], "CRITICAL")
        self.assertEqual(ep_case["severity"], "CRITICAL")
        self.assertEqual(len(parent_inc["combined_timeline"]), 2)

    def test_on_demand_case_graph_generation_and_persistence(self):
        """Graph không tự vẽ real-time; chỉ dựng khi gọi On-Demand và lưu bền vững qua soc_state.json"""
        eicar_hash = "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267"
        ep_info = ingest_alert_into_case({
            "source": "Wazuh FIM (syscheck)",
            "rule_id": "554",
            "level": 10,
            "title": "Malicious Webshell & Reverse Shell Detected",
            "agent": "victim-linux-server",
            "agent_id": "002",
            "src_ip": "unknown",
            "agent_ip": "192.168.214.10",
            "victim_ip": "192.168.214.10",
            "file_path": "/var/www/html/shell.php",
            "event_type": "added",
            "primary_hash": eicar_hash,
            "process_name": "/bin/bash",
            "process_id": "9981",
            "mitre": ["T1059 - Command and Scripting Interpreter"],
        }, now_ts=3000000.0)
        ep_case = ep_info["case"]
        # 1. Mặc định chưa có attack_graph (không vẽ real-time tốn tài nguyên)
        self.assertIsNone(ep_case.get("attack_graph"))

        STATE["endpoint_containment"]["002"] = {
            "agent_id": "002",
            "victim_ip": "192.168.214.10",
            "isolation_status": "ISOLATED (LOCKED)",
        }
        finalize_case_analysis(
            ep_case["id"],
            verdict="TRUE POSITIVE",
            mitre_tags=["T1059 - Command and Scripting Interpreter"],
            ti_summary="MISP EICAR Malicious",
            endpoint_response="Phase 2: ISOLATED (LOCKED)",
        )
        # Vẫn chưa tự vẽ graph sau finalize
        self.assertIsNone(ep_case.get("attack_graph"))

        # 2. Kích hoạt vẽ On-Demand
        ok, graph, msg = build_and_save_case_graph(ep_case["id"])
        self.assertTrue(ok, msg)
        self.assertIsNotNone(graph)
        self.assertEqual(graph["case_id"], ep_case["id"])
        self.assertEqual(graph["generated_at_alert_count"], 1)

        node_types = {n["type"] for n in graph["nodes"]}
        self.assertIn("vector", node_types)
        self.assertIn("target", node_types)
        self.assertIn("artifact_file", node_types)
        self.assertIn("artifact_hash", node_types)
        self.assertIn("artifact_proc", node_types)
        self.assertIn("soar_action", node_types)
        self.assertGreater(len(graph["edges"]), 0)
        self.assertIn("192.168.214.10", graph["attack_path_summary"])

        # 3. Kiểm tra lưu & khôi phục graph bền vững qua persistent state
        with tempfile.TemporaryDirectory() as tmpdir:
            temp_state_file = os.path.join(tmpdir, "soc_state.json")
            with patch.dict(os.environ, {"SOC_DISABLE_STATE_PERSISTENCE": "0"}):
                self.assertTrue(save_persistent_state(state_file=temp_state_file))
                STATE["cases"] = []
                self.assertTrue(load_persistent_state(state_file=temp_state_file))
                self.assertEqual(len(STATE["cases"]), 1)
                restored_graph = STATE["cases"][0].get("attack_graph")
                self.assertIsNotNone(restored_graph)
                self.assertEqual(len(restored_graph["nodes"]), len(graph["nodes"]))
                self.assertEqual(len(restored_graph["edges"]), len(graph["edges"]))

    def test_asset_manager_crud_and_case_counting(self):
        """Kiểm tra khởi tạo 5 thiết bị Lab mặc định, thêm/sửa/xóa Asset và đếm Case tự động theo thiết bị"""
        defaults = ensure_default_assets()
        self.assertEqual(len(defaults), 5)
        self.assertTrue(any(a["name"] == "pfSense Firewall Gateway" and "firewall" in a["labels"] and a["owner"] == "NetSec Team" for a in defaults))
        self.assertTrue(any(a["name"] == "Victim Windows 10 Workstation" and "máy trạm" in a["labels"] and a["owner"] == "IT Operations" for a in defaults))

        # Thêm thiết bị mới qua upsert_asset
        ok, new_asset, msg = upsert_asset({
            "name": "Internal GitLab Server",
            "ip": "192.168.214.25",
            "agent_id": "004",
            "labels": "linux, server, git",
            "owner": "DevOps Team",
        })
        self.assertTrue(ok, msg)
        self.assertEqual(new_asset["name"], "Internal GitLab Server")
        self.assertEqual(new_asset["labels"], ["linux", "server", "git"])
        self.assertEqual(new_asset["owner"], "DevOps Team")
        self.assertEqual(new_asset["case_count"], 0)

        # Tạo Network Case nhắm vào 192.168.214.10 và Endpoint Case trên agent_id=002
        net_info = ingest_alert_into_case({
            "source": "pfSense / Suricata Syslog",
            "rule_id": "100300",
            "level": 10,
            "title": "ET WEB_SERVER Shell Upload Attempt",
            "src_ip": "192.168.63.145",
            "victim_ip": "192.168.214.10",
            "mitre": ["T1190"],
        }, now_ts=4000000.0)
        ep_info = ingest_alert_into_case({
            "source": "Wazuh FIM (syscheck)",
            "rule_id": "554",
            "level": 8,
            "title": "Webshell created in /var/www/html",
            "agent": "victim-linux-server",
            "agent_id": "002",
            "src_ip": "unknown",
            "agent_ip": "192.168.214.10",
            "victim_ip": "192.168.214.10",
            "file_path": "/var/www/html/cmd.php",
            "event_type": "added",
        }, now_ts=4000100.0)
        net_id = net_info["case"]["id"]
        ep_id = ep_info["case"]["id"]

        enriched = get_assets_with_case_counts()
        self.assertEqual(len(enriched), 6)
        linux_srv = next(a for a in enriched if a["id"] == "ASSET-0003")
        self.assertEqual(linux_srv["name"], "Victim Linux Web Server")
        self.assertEqual(linux_srv["case_count"], 2)
        self.assertEqual(linux_srv["open_case_count"], 2)
        self.assertEqual(set(linux_srv["case_ids"]), {net_id, ep_id})

        # Đảm bảo pfSense không bị đếm nhầm Case nội bộ LAN .214.10
        pfsense_asset = next(a for a in enriched if a["id"] == "ASSET-0001")
        self.assertEqual(pfsense_asset["case_count"], 0)

        # Kiểm tra Agent Memory bổ sung ngữ cảnh Asset Memory
        mem = get_agent_memory_context(src_ip="unknown", agent_id="002", case_id=ep_id)
        self.assertIn("[Asset Memory]", mem)
        self.assertIn("Victim Linux Web Server", mem)
        self.assertIn("Web App Team", mem)

        # Kiểm tra cập nhật và lưu bền vững qua soc_state.json
        ok_upd, updated_asset, _ = upsert_asset({
            "id": new_asset["id"],
            "name": "Internal GitLab Runner",
            "ip": "192.168.214.25",
            "agent_id": "004",
            "labels": ["linux", "server"],
            "owner": "Platform Team",
        })
        self.assertTrue(ok_upd)
        self.assertEqual(updated_asset["name"], "Internal GitLab Runner")
        self.assertEqual(updated_asset["owner"], "Platform Team")

        with tempfile.TemporaryDirectory() as tmpdir:
            temp_state_file = os.path.join(tmpdir, "soc_state.json")
            with patch.dict(os.environ, {"SOC_DISABLE_STATE_PERSISTENCE": "0"}):
                self.assertTrue(save_persistent_state(state_file=temp_state_file))
                STATE["assets"] = []
                STATE["dismissed_asset_agents"] = []
                self.assertTrue(load_persistent_state(state_file=temp_state_file))
                self.assertEqual(len(STATE["assets"]), 6)
                self.assertTrue(any(a["name"] == "Internal GitLab Runner" for a in STATE["assets"]))

        # Kiểm tra xóa thiết bị
        ok_del, del_msg = delete_asset(new_asset["id"])
        self.assertTrue(ok_del, del_msg)
        self.assertEqual(len(get_assets_with_case_counts()), 5)

    def test_flexible_direction_filter_and_anti_stuck_slm(self):
        """Kiểm tra lọc nhiễu Suricata/filterlog, đảo chiều response linh hoạt giữ nguyên lateral movement, chống kẹt SLM và UTC+7."""
        from datetime import datetime, timezone, timedelta

        last_alert_time.clear()

        # 1. Suricata HTTP / Applayer decoder noise phải bị bỏ qua
        raw_http_noise = {
            "id": "noise-http-1",
            "rule": {"id": "100200", "level": 7, "description": "Suricata NIDS Alert", "groups": ["suricata", "ids"]},
            "agent": {"id": "001", "name": "pfsense", "ip": "192.168.1.1"},
            "data": {"srcip": "192.168.214.10", "dstip": "192.168.63.140"},
            "full_log": (
                "10/30/2026-15:24:15.123456  [**] [1:2221010:1] "
                "SURICATA HTTP unable to match response to request [**] "
                "[Classification: Generic Protocol Command Decode] [Priority: 3] "
                "{TCP} 192.168.214.10:3000 -> 192.168.63.140:57158"
            ),
        }
        with patch("watchers.tailers.threading.Thread"):
            ev_noise = process_alert_event(raw_http_noise, is_historical=False)
        self.assertIsNone(ev_noise)
        self.assertTrue(should_ignore_alert("192.168.214.10", "192.168.63.140", "SURICATA Applayer Detect protocol only one direction"))

        # 2. Chiều response server -> client (403 Forbidden :80 -> :45586) phải tự động đảo về Client -> Server
        raw_403 = {
            "id": "resp-403-1",
            "rule": {"id": "100200", "level": 7, "description": "Suricata NIDS Alert", "groups": ["suricata", "ids"]},
            "agent": {"id": "001", "name": "pfsense", "ip": "192.168.1.1"},
            "data": {"srcip": "192.168.214.10", "dstip": "192.168.63.140"},
            "full_log": (
                "10/30/2026-15:24:18.123456  [**] [1:2101201:10] "
                "GPL WEB_SERVER 403 Forbidden [**] "
                "[Classification: Attempted Information Leak] [Priority: 2] "
                "{TCP} 192.168.214.10:80 -> 192.168.63.140:45586"
            ),
        }
        with patch("watchers.tailers.threading.Thread"):
            ev_403 = process_alert_event(raw_403, is_historical=False)
        self.assertIsNotNone(ev_403)
        self.assertEqual(ev_403.src_ip, "192.168.63.140")
        self.assertEqual(ev_403.victim_ip, "192.168.214.10")
        self.assertIn("192.168.63.140 -> 192.168.214.10", ev_403.title)

        # 3. KHÔNG hardcode chiều: máy nội bộ bị nhiễm tấn công ngang (ephemeral -> 445) vẫn là attacker
        raw_lateral = {
            "id": "lat-smb-1",
            "rule": {"id": "100200", "level": 10, "description": "Suricata NIDS Alert", "groups": ["suricata", "ids"]},
            "agent": {"id": "003", "name": "victim-win10", "ip": "192.168.45.10"},
            "data": {"srcip": "192.168.214.10", "dstip": "192.168.45.10"},
            "full_log": (
                "10/30/2026-15:40:00.000000  [**] [1:2024217:2] "
                "ET EXPLOIT Possible ETERNALBLUE MS17-010 SMB RCE [**] "
                "[Classification: Attempted Administrator Privilege Gain] [Priority: 1] "
                "{TCP} 192.168.214.10:52000 -> 192.168.45.10:445"
            ),
        }
        with patch("watchers.tailers.threading.Thread"):
            ev_lat = process_alert_event(raw_lateral, is_historical=False)
        self.assertIsNotNone(ev_lat)
        self.assertEqual(ev_lat.src_ip, "192.168.214.10")
        self.assertEqual(ev_lat.victim_ip, "192.168.45.10")
        _, _, _, _, flipped_lat = normalize_network_direction("192.168.214.10", "192.168.45.10", full_log=raw_lateral["full_log"])
        self.assertFalse(flipped_lat)

        # 4. pfSense filterlog: bỏ out-of-state TCP PA / Wazuh 1514, giữ TCP SYN (S)
        raw_fw_pa = {
            "id": "fw-pa-1",
            "rule": {"id": "100101", "level": 7, "description": "pfSense firewall blocked traffic", "groups": ["pfsense", "firewall_block"]},
            "agent": {"id": "001", "name": "pfsense", "ip": "192.168.1.1"},
            "data": {"srcip": "192.168.214.10", "dstip": "192.168.171.34"},
            "full_log": "Oct 30 15:36:29 pfSense filterlog[1234]: 1,68,,1792774993,em2,match,block,in,4,0x0,,64,12407,0,DF,6,tcp,194,192.168.214.10,192.168.171.34,40598,1514,142,PA",
        }
        with patch("watchers.tailers.threading.Thread"):
            ev_pa = process_alert_event(raw_fw_pa, is_historical=False)
        self.assertIsNone(ev_pa)
        self.assertTrue(should_ignore_alert(
            "192.168.214.10",
            "192.168.63.140",
            "filterlog[99]: 1,68,,1792774993,em2,match,block,in,4,0x0,,64,12407,0,DF,6,tcp,60,192.168.214.10,192.168.63.140,80,45586,0,RA",
        ))

        raw_fw_syn = {
            "id": "fw-syn-1",
            "rule": {"id": "100101", "level": 7, "description": "pfSense firewall blocked traffic", "groups": ["pfsense", "firewall_block"]},
            "agent": {"id": "001", "name": "pfsense", "ip": "192.168.1.1"},
            "data": {"srcip": "192.168.214.10", "dstip": "192.168.45.10"},
            "full_log": "Oct 30 15:41:00 pfSense filterlog[1234]: 1,68,,1792774994,em2,match,block,in,4,0x0,,64,12408,0,DF,6,tcp,60,192.168.214.10,192.168.45.10,55123,445,0,S",
        }
        with patch("watchers.tailers.threading.Thread"):
            ev_syn = process_alert_event(raw_fw_syn, is_historical=False)
        self.assertIsNotNone(ev_syn)
        self.assertEqual(ev_syn.src_ip, "192.168.214.10")
        self.assertEqual(ev_syn.victim_ip, "192.168.45.10")

        # 5. Chống kẹt SLM: pending_slm_reason khi is_analyzing, tự mở khóa sau timeout >90s, slm_calls==0, và controller follow-up
        STATE["cases"] = []
        info1 = ingest_alert_into_case({
            "source": "pfSense / Suricata Syslog",
            "rule_id": "100101",
            "level": 7,
            "title": "pfSense SYN scan to 445",
            "src_ip": "192.168.63.140",
            "victim_ip": "192.168.214.10",
            "mitre": ["T1046"],
        }, now_ts=5000000.0)
        self.assertTrue(info1["should_call_slm"])
        case_obj = info1["case"]

        case_obj["is_analyzing"] = True
        case_obj["analyzing_since_ts"] = 5000005.0
        info_busy = ingest_alert_into_case({
            "source": "pfSense / Suricata Syslog",
            "rule_id": "100200",
            "level": 10,
            "title": "ET EXPLOIT SQLi Attempt",
            "src_ip": "192.168.63.140",
            "victim_ip": "192.168.214.10",
            "mitre": ["T1190"],
        }, now_ts=5000010.0)
        self.assertFalse(info_busy["should_call_slm"])
        self.assertTrue(case_obj.get("pending_slm_reason"))

        # Quá 90s -> tự động mở khóa is_analyzing
        info_timeout = ingest_alert_into_case({
            "source": "pfSense / Suricata Syslog",
            "rule_id": "100201",
            "level": 9,
            "title": "ET WEB_SERVER Directory Traversal",
            "src_ip": "192.168.63.140",
            "victim_ip": "192.168.214.10",
            "mitre": ["T1190"],
        }, now_ts=5000110.0)
        self.assertTrue(info_timeout["should_call_slm"])
        self.assertFalse(case_obj["is_analyzing"])

        # Nếu slm_calls == 0 và không bị kẹt lock -> tự kích hoạt lại SLM
        case_obj["slm_calls"] = 0
        info_zero = ingest_alert_into_case({
            "source": "pfSense / Suricata Syslog",
            "rule_id": "100201",
            "level": 9,
            "title": "ET WEB_SERVER Directory Traversal",
            "src_ip": "192.168.63.140",
            "victim_ip": "192.168.214.10",
            "mitre": ["T1190"],
        }, now_ts=5000115.0)
        self.assertTrue(info_zero["should_call_slm"])

        # Kiểm tra controller finally: phát hiện pending_slm_reason đặt trong lúc SLM chạy -> xếp lịch follow-up thread
        STATE["cases"] = []
        def fake_llm_with_midflight_alert(*args, **kwargs):
            if STATE["cases"]:
                STATE["cases"][0]["pending_slm_reason"] = "Bổ sung rule mới trong lúc đang phân tích"
            return {"message": {"content": "FINAL VERDICT: SUSPICIOUS\nMITRE: T1046\nDo quét cổng."}}

        with patch("core.controller.call_ollama", side_effect=fake_llm_with_midflight_alert), \
             patch("core.controller.tool_check_ip_reputation", return_value="Threat Intel Mock: 192.168.63.140 Clean"), \
             patch("core.controller.tool_block_firewall_ip", return_value="Thành công: Đã chặn 192.168.63.140 (Mock)"), \
             patch("core.controller.threading.Thread") as mock_thread:
            run_agent_loop({
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100101",
                "level": 7,
                "title": "SYN Scan detected",
                "src_ip": "192.168.63.140",
                "victim_ip": "192.168.214.10",
                "mitre": ["T1046"],
            })
            self.assertTrue(mock_thread.called)
            followup_payload = mock_thread.call_args.kwargs["args"][0]
            self.assertTrue(followup_payload.get("_followup_slm"))
            self.assertEqual(followup_payload.get("_replay_case_id"), STATE["cases"][0]["id"])

        # 6. Múi giờ UTC+7 (Asia/Ho_Chi_Minh) & làm sạch CASE-0004 nhiễu khi load_persistent_state
        sample_ts = 1794670455.0
        expected_vn = datetime.fromtimestamp(sample_ts, timezone(timedelta(hours=7))).strftime("%H:%M:%S")
        self.assertEqual(format_vn_time(sample_ts), expected_vn)

        with tempfile.TemporaryDirectory() as tmpdir:
            temp_state_file = os.path.join(tmpdir, "soc_state.json")
            persisted_payload = {
                "cases": [
                    {
                        "id": "CASE-0004",
                        "domain": "NETWORK",
                        "status": "OPEN",
                        "slm_calls": 0,
                        "alert_count": 3,
                        "first_alert_ts": sample_ts,
                        "last_alert_ts": sample_ts,
                        "incident_alerts": [
                            {
                                "src_ip": "192.168.214.10",
                                "dest_ip": "192.168.63.140",
                                "title": "Suricata NIDS: SURICATA HTTP unable to match response to request",
                                "full_log": "{TCP} 192.168.214.10:3000 -> 192.168.63.140:57158",
                            },
                            {
                                "src_ip": "192.168.214.10",
                                "dest_ip": "192.168.63.140",
                                "title": "Suricata NIDS: GPL WEB_SERVER 403 Forbidden",
                                "full_log": "{TCP} 192.168.214.10:80 -> 192.168.63.140:45586",
                            },
                            {
                                "src_ip": "192.168.214.10",
                                "dest_ip": "192.168.171.34",
                                "title": "pfSense firewall blocked traffic",
                                "full_log": "filterlog[1]: 1,68,,1792774993,em2,match,block,in,4,0x0,,64,12407,0,DF,6,tcp,194,192.168.214.10,192.168.171.34,40598,1514,142,PA",
                            },
                        ],
                    },
                    {
                        "id": "CASE-0001",
                        "domain": "NETWORK",
                        "status": "OPEN",
                        "slm_calls": 1,
                        "alert_count": 2,
                        "first_alert_ts": sample_ts,
                        "last_alert_ts": sample_ts,
                        "created_at": "OLD_UTC",
                        "updated_at": "OLD_UTC",
                        "incident_alerts": [
                            {
                                "src_ip": "192.168.63.140",
                                "dest_ip": "192.168.214.10",
                                "title": "ET SCAN Nmap SYN",
                                "full_log": "SYN scan 192.168.63.140:55555 -> 192.168.214.10:80",
                                "captured_at_ts": sample_ts,
                                "captured_at": "OLD_UTC",
                            }
                        ],
                    },
                ],
                "assets": [],
                "decisions": [],
                "reasoning_stream": [],
                "parent_incidents": [],
            }
            with open(temp_state_file, "w", encoding="utf-8") as f:
                json.dump(persisted_payload, f)

            with patch.dict(os.environ, {"SOC_DISABLE_STATE_PERSISTENCE": "0"}):
                self.assertTrue(load_persistent_state(state_file=temp_state_file))

            self.assertEqual(len(STATE["cases"]), 1)
            self.assertEqual(STATE["cases"][0]["id"], "CASE-0001")
            self.assertEqual(STATE["cases"][0]["created_at"], expected_vn)
            self.assertEqual(STATE["cases"][0]["updated_at"], expected_vn)
            self.assertEqual(STATE["cases"][0]["incident_alerts"][0]["captured_at"], expected_vn)

    def test_contingency_room_drag_case_board_and_reversible_decisions(self):
        """Kiểm tra Contingency Room: tạo phòng, kéo Case vào Room, Dashboard Board, Chat @ai & Decisions có nút Đảo ngược."""
        ensure_default_assets()
        defaults = ensure_default_rooms()
        self.assertEqual(len(defaults), 1)
        self.assertEqual(defaults[0]["id"], "ROOM-0001")

        # 1. Tạo Room tác chiến mới
        ok_room, room2, msg_room = create_contingency_room({
            "name": "Chiến dịch ứng phó Webshell Server .10",
            "stage": "Containment",
            "priority": "CRITICAL",
        })
        self.assertTrue(ok_room, msg_room)
        self.assertEqual(room2["id"], "ROOM-0002")

        # 2. Tạo Case Network & Endpoint với hành động SOAR tự động -> đồng bộ thành Decisions có thể đảo ngược
        net_info = ingest_alert_into_case({
            "source": "pfSense / Suricata Syslog",
            "rule_id": "100300",
            "level": 10,
            "title": "ET EXPLOIT Web Shell Upload Attempt",
            "src_ip": "192.168.63.240",
            "victim_ip": "192.168.214.10",
            "mitre": ["T1190"],
        }, now_ts=6000000.0)
        net_id = net_info["case"]["id"]
        STATE["stats"]["blocked_ips"].append("192.168.63.240")
        STATE["pfsense_block_details"]["192.168.63.240"] = "AI SOC blocked: T1190"
        finalize_case_analysis(
            net_id,
            verdict="TRUE POSITIVE",
            mitre_tags=["T1190"],
            has_blocked_ip=True,
        )

        ep_info = ingest_alert_into_case({
            "source": "Wazuh FIM (syscheck)",
            "rule_id": "554",
            "level": 10,
            "title": "Malicious webshell dropped and executed",
            "agent": "victim-linux-server",
            "agent_id": "002",
            "src_ip": "unknown",
            "agent_ip": "192.168.214.10",
            "victim_ip": "192.168.214.10",
            "file_path": "/var/www/html/shell.php",
            "mitre": ["T1505"],
        }, now_ts=6000050.0)
        ep_id = ep_info["case"]["id"]
        STATE["endpoint_containment"]["002"] = {
            "agent_id": "002",
            "isolation_status": "ISOLATED (LOCKED)",
            "reason": "Webshell execution",
            "updated_at": "23:45:00",
        }
        finalize_case_analysis(
            ep_id,
            verdict="TRUE POSITIVE",
            mitre_tags=["T1505"],
            endpoint_response="Phase 1 -> Phase 2: Giữ khóa cô lập mạng",
        )

        # 3. Kéo cả 2 Case vào ROOM-0002 & kiểm tra Board metrics
        ok_a1, r_after1, _ = attach_case_to_room("ROOM-0002", net_id)
        self.assertTrue(ok_a1)
        ok_a2, r_after2, _ = attach_case_to_room("ROOM-0002", ep_id)
        self.assertTrue(ok_a2)

        board = r_after2["board"]
        self.assertEqual(board["case_count"], 2)
        self.assertEqual(board["in_progress_cases_count"], 2)
        self.assertEqual(board["exploited_open_count"], 2)
        self.assertGreaterEqual(board["compromised_assets_count"], 1)
        self.assertEqual(board["unflagged_assets_count"], 5 - board["compromised_assets_count"])
        self.assertGreaterEqual(board["open_decisions_count"], 2)
        self.assertEqual(board["exceptions_reverted_count"], 0)
        self.assertGreaterEqual(board["mitre_techniques_count"], 2)

        # 4. Thực thi Decision thủ công (FLAG_ASSET, CLOSE_CASE) và kiểm tra Đảo ngược thực tế (kể cả BLOCK_IP & ISOLATE_ENDPOINT)
        with patch("tools.firewall_tools.tool_block_firewall_ip", return_value="Thành công: Đã thêm IP 192.168.63.240"), \
             patch("tools.firewall_tools.tool_unblock_firewall_ip", return_value="Thành công: Đã gỡ IP 192.168.63.240") as mock_unblock, \
             patch("tools.wazuh_tools.dispatch_wazuh_ar", return_value=(True, "Wazuh AR OK")) as mock_wazuh:

            # 4a. FLAG_ASSET -> đảo ngược gỡ cờ
            ok_flag, flag_res, _ = create_and_execute_decision("ROOM-0002", {
                "case_id": ep_id,
                "action_type": "FLAG_ASSET",
                "target": "ASSET-0004",
                "reason": "Nghi ngờ lây lan sang Win10",
            })
            self.assertTrue(ok_flag)
            self.assertIn("ASSET-0004", flag_res["room"]["flagged_asset_ids"])
            self.assertGreaterEqual(flag_res["room"]["board"]["compromised_assets_count"], 2)

            ok_unflag, unflag_res, _ = revert_tactical_decision(flag_res["decision"]["id"], reason="Win10 không bị ảnh hưởng")
            self.assertTrue(ok_unflag)
            self.assertEqual(unflag_res["decision"]["status"], "REVERTED")
            self.assertNotIn("ASSET-0004", unflag_res["room"]["flagged_asset_ids"])

            # 4b. CLOSE_CASE -> đảo ngược mở lại Case
            ok_close, close_res, _ = create_and_execute_decision("ROOM-0002", {
                "case_id": net_id,
                "action_type": "CLOSE_CASE",
                "target": net_id,
                "reason": "Đóng tạm để kiểm tra",
            })
            self.assertTrue(ok_close)
            self.assertEqual(next(c for c in STATE["cases"] if c["id"] == net_id)["status"], "CLOSED")

            ok_reopen, _, _ = revert_tactical_decision(close_res["decision"]["id"], reason="Phát hiện thêm log mới")
            self.assertTrue(ok_reopen)
            self.assertEqual(next(c for c in STATE["cases"] if c["id"] == net_id)["status"], "OPEN")

            # 4c. Đảo ngược Decision AI_SOAR BLOCK_IP -> gỡ IP khỏi blocked_ips & gọi tool_unblock_firewall_ip -> Reapply
            block_dec = next(d for d in STATE["tactical_decisions"] if d["action_type"] == "BLOCK_IP" and d["target"] == "192.168.63.240")
            ok_rev_blk, rev_blk_res, _ = revert_tactical_decision(block_dec["id"], reason="Gỡ chặn kiểm thử")
            self.assertTrue(ok_rev_blk)
            self.assertTrue(mock_unblock.called)
            self.assertEqual(rev_blk_res["decision"]["status"], "REVERTED")
            self.assertNotIn("192.168.63.240", STATE["stats"]["blocked_ips"])

            ok_reapply, reapply_res, _ = reapply_tactical_decision(block_dec["id"])
            self.assertTrue(ok_reapply)
            self.assertEqual(reapply_res["decision"]["status"], "ACTIVE")
            self.assertIn("192.168.63.240", STATE["stats"]["blocked_ips"])

            # 4d. Đảo ngược ISOLATE_ENDPOINT -> chuyển Agent 002 sang UNISOLATED
            ep_dec = next(d for d in STATE["tactical_decisions"] if d["action_type"] == "ISOLATE_ENDPOINT" and d["target"] == "002")
            ok_rev_ep, _, _ = revert_tactical_decision(ep_dec["id"], reason="Mở cô lập mạng máy chủ Web")
            self.assertTrue(ok_rev_ep)
            self.assertTrue(mock_wazuh.called)
            self.assertEqual(STATE["endpoint_containment"]["002"]["isolation_status"], "UNISOLATED (FILE QUARANTINED)")

        # 5. Chat Room gọi Qwen AI Agent thật (mock call_ollama 2 bước: gọi tool + trả lời tổng hợp)
        with patch("tools.firewall_tools.tool_block_firewall_ip", return_value="Firewall Blocked OK") as mock_ai_fw_block, \
             patch("tools.firewall_tools.tool_unblock_firewall_ip", return_value="Firewall Unblocked OK") as mock_ai_fw_unblock, \
             patch("core.contingency_room.call_ollama") as mock_room_llm:
            mock_room_llm.side_effect = [
                {
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "function": {
                                    "name": "tool_room_execute_decision",
                                    "arguments": {
                                        "action_type": "BLOCK_IP",
                                        "target": "192.168.63.241",
                                        "reason": "Qwen AI đề xuất chặn IP lateral trong ROOM-0002",
                                        "case_id": net_id,
                                    },
                                }
                            }
                        ],
                    }
                },
                {
                    "message": {
                        "role": "assistant",
                        "content": f"Báo cáo tác chiến ROOM-0002: Đã phân tích Case {net_id} và thực thi BLOCK_IP 192.168.63.241 kèm nút đảo ngược.",
                    }
                },
            ]
            ok_msg, room_chat, _ = post_room_message("ROOM-0002", {
                "sender": "SOC Commander",
                "case_id": net_id,
                "text": "Phân tích tình hình ROOM-0002 và chặn IP 192.168.63.241 giúp tôi.",
            })
            self.assertTrue(ok_msg)
            self.assertEqual(mock_room_llm.call_count, 2)
            self.assertTrue(mock_ai_fw_block.called)
            self.assertFalse(room_chat["ai_thinking"])
            self.assertTrue(any(m["role"] == "COMMANDER" for m in room_chat["messages"]))
            self.assertTrue(
                any(
                    m["role"] == "AI_AGENT"
                    and m["sender"].startswith("Qwen AI (")
                    and "ROOM-0002" in m["text"]
                    for m in room_chat["messages"]
                )
            )
            ai_dec = next(
                d for d in STATE["tactical_decisions"]
                if d["action_type"] == "BLOCK_IP" and d["target"] == "192.168.63.241"
            )
            self.assertEqual(ai_dec["status"], "ACTIVE")

            ok_rev_ai, rev_ai_res, _ = revert_tactical_decision(
                ai_dec["id"],
                reason="Hoàn tác quyết định BLOCK_IP do AI đề xuất",
            )
            self.assertTrue(ok_rev_ai)
            self.assertTrue(mock_ai_fw_unblock.called)
            self.assertEqual(rev_ai_res["decision"]["status"], "REVERTED")
            self.assertGreaterEqual(room_chat["board"]["exceptions_reverted_count"], 3)

        # 6. Cập nhật Room, gỡ Case & lưu/khôi phục bền vững qua soc_state.json
        ok_upd, room_upd, _ = update_contingency_room("ROOM-0002", {"stage": "Post-Incident"})
        self.assertTrue(ok_upd)
        self.assertEqual(room_upd["stage"], "Post-Incident")

        with tempfile.TemporaryDirectory() as tmpdir:
            temp_state_file = os.path.join(tmpdir, "soc_state.json")
            with patch.dict(os.environ, {"SOC_DISABLE_STATE_PERSISTENCE": "0"}):
                self.assertTrue(save_persistent_state(state_file=temp_state_file))
                STATE["contingency_rooms"] = []
                STATE["tactical_decisions"] = []
                STATE.pop("_rooms_initialized", None)
                self.assertTrue(load_persistent_state(state_file=temp_state_file))
                overview = get_contingency_rooms_overview()
                self.assertEqual(len(overview["rooms"]), 2)
                restored_r2 = next(r for r in overview["rooms"] if r["id"] == "ROOM-0002")
                self.assertEqual(restored_r2["stage"], "Post-Incident")
                self.assertGreaterEqual(restored_r2["board"]["case_count"], 2)

        ok_det, room_det, _ = detach_case_from_room("ROOM-0002", net_id)
        self.assertTrue(ok_det)
        self.assertNotIn(net_id, room_det["case_ids"])

        ok_del, _ = delete_contingency_room("ROOM-0002")
        self.assertTrue(ok_del)
        self.assertEqual(len(get_contingency_rooms_overview()["rooms"]), 1)

    def test_active_controls_dedup_orphan_drift_and_multi_case_room_surface(self):
        """Khử trùng legacy RELEASE_ENDPOINT, phát hiện Orphan Isolation trên Agent 002, tự liên kết Case mới vào Room & phát hiện Drift"""
        ensure_default_rooms()
        ensure_default_assets()

        # 1. Tạo legacy duplicate RELEASE_ENDPOINT cũ (giống DEC-0002..0006 bị kẹt trước đây)
        c_old = ingest_alert_into_case({
            "source": "Wazuh FIM",
            "level": 10,
            "title": "Old FIM Alert on 002",
            "agent_id": "002",
            "agent_name": "ubuntu-web",
            "victim_ip": "192.168.214.10",
            "file_path": "/tmp/old.txt",
        })["case"]
        finalize_case_analysis(c_old["id"], verdict="FALSE POSITIVE", summary_text="Old test")
        STATE["tactical_decisions"] = [
            {
                "id": "DEC-0002",
                "room_id": "",
                "case_id": c_old["id"],
                "action_type": "RELEASE_ENDPOINT",
                "target": "002",
                "title": "Old Release 1",
                "status": "ACTIVE",
                "created_at_ts": 100.0,
            },
            {
                "id": "DEC-0003",
                "room_id": "",
                "case_id": c_old["id"],
                "action_type": "RELEASE_ENDPOINT",
                "target": "002",
                "title": "Old Release 2",
                "status": "ACTIVE",
                "created_at_ts": 200.0,
            },
        ]

        # 2. Thực tế hạ tầng đang ISOLATED (LOCKED) không có source_case_id (Orphan)
        STATE["endpoint_containment"]["002"] = {
            "agent_id": "002",
            "agent_name": "ubuntu-web",
            "victim_ip": "192.168.214.10",
            "phase": "PHASE_2_COMPLETED",
            "isolation_status": "ISOLATED (LOCKED)",
            "reason": "Khóa cô lập chưa rõ nguồn",
            "updated_at": "10:05:31",
            "updated_at_ts": time.time(),
        }

        # 3. Kéo Case tấn công mạng mới (Kali 192.168.63.140 -> 192.168.214.10) vào ROOM-0001
        c_net = ingest_alert_into_case({
            "source": "Suricata NIDS",
            "level": 10,
            "title": "Kali Attack on Linux Web Server",
            "src_ip": "192.168.63.140",
            "victim_ip": "192.168.214.10",
            "dest_ip": "192.168.214.10",
        })["case"]
        finalize_case_analysis(c_net["id"], verdict="SUSPICIOUS", summary_text="Network scan against .214.10")
        ok_att, _, _ = attach_case_to_room("ROOM-0001", c_net["id"])
        self.assertTrue(ok_att)

        overview = get_contingency_rooms_overview()
        active_ep = [d for d in overview["decisions"] if d.get("control_key") == "ENDPOINT_ISOLATION:002" and d.get("status") == "ACTIVE"]
        self.assertEqual(len(active_ep), 1)
        ep_dec = active_ep[0]
        self.assertEqual(ep_dec["action_type"], "ISOLATE_ENDPOINT")
        self.assertTrue(ep_dec["is_orphan"])
        self.assertIn("Nguồn không xác định", ep_dec["source_label"])
        self.assertIn(c_net["id"], ep_dec["control_cases"])

        room1 = next(r for r in overview["rooms"] if r["id"] == "ROOM-0001")
        self.assertTrue(any(d["id"] == ep_dec["id"] for d in room1["room_decisions"]))

        # Kiểm tra Asset Manager có active_control link tới Decision
        assets = get_assets_with_case_counts()
        ep_asset = next(a for a in assets if a.get("agent_id") == "002")
        self.assertIsNotNone(ep_asset.get("active_control"))
        self.assertEqual(ep_asset["active_control"]["decision_id"], ep_dec["id"])

        # 4. Drift Reconciliation: hạ tầng tự chuyển UNISOLATED bên ngoài -> Decision chuyển REVERTED
        STATE["endpoint_containment"]["002"]["isolation_status"] = "UNISOLATED (FILE QUARANTINED)"
        overview_after = get_contingency_rooms_overview()
        ep_after = next(d for d in overview_after["decisions"] if d["id"] == ep_dec["id"])
        self.assertEqual(ep_after["status"], "REVERTED")
        self.assertEqual(ep_after["drift_status"], "DRIFT_UNISOLATED")

    def test_ai_revert_proposal_safety_gate_mandatory_reason_idempotency_and_ttl(self):
        """AI chỉ tạo pending_revert_proposal (không tự mở khóa); Revert cần lý do bắt buộc, idempotent, ghi timeline đa Case & TTL tự hết hạn"""
        from tools.wazuh_tools import tool_wazuh_endpoint_response

        ensure_default_rooms()
        ensure_default_assets()

        with patch("tools.wazuh_tools.dispatch_wazuh_ar", return_value=(True, "Wazuh AR OK")), \
             patch("tools.firewall_tools.tool_block_firewall_ip", return_value="Blocked OK"), \
             patch("tools.firewall_tools.tool_unblock_firewall_ip", return_value="Unblocked OK"):
            c_ep = ingest_alert_into_case({
                "source": "Wazuh EDR",
                "level": 12,
                "title": "Backdoor on 002",
                "agent_id": "002",
                "agent_name": "ubuntu-web",
                "victim_ip": "192.168.214.10",
            })["case"]
            tool_wazuh_endpoint_response(agent_id="002", action="keep_isolated", reason="Reverse shell", case_id=c_ep["id"])
            finalize_case_analysis(c_ep["id"], verdict="TRUE POSITIVE", summary_text="Isolated 002", endpoint_response="Phase 2: Giữ khóa cô lập mạng")

            c_net = ingest_alert_into_case({
                "source": "Suricata NIDS",
                "level": 10,
                "title": "Lateral attack hitting 192.168.214.10",
                "src_ip": "192.168.63.145",
                "victim_ip": "192.168.214.10",
                "dest_ip": "192.168.214.10",
            })["case"]
            finalize_case_analysis(c_net["id"], verdict="SUSPICIOUS", summary_text="Hitting 214.10")
            attach_case_to_room("ROOM-0001", c_net["id"])

            # Idempotent reuse: gọi tạo lại ISOLATE_ENDPOINT cho 002 không sinh bản ghi trùng
            dec_before = next(d for d in STATE["tactical_decisions"] if d.get("control_key") == "ENDPOINT_ISOLATION:002" and d["status"] == "ACTIVE")
            ok_reuse, reuse_res, _ = create_and_execute_decision("ROOM-0001", {
                "action_type": "ISOLATE_ENDPOINT",
                "target": "002",
                "case_id": c_net["id"],
                "reason": "Gia hạn kiểm soát",
                "ttl_seconds": 7200,
            })
            self.assertTrue(ok_reuse)
            self.assertEqual(reuse_res["decision"]["id"], dec_before["id"])
            self.assertEqual(
                len([d for d in STATE["tactical_decisions"] if d.get("control_key") == "ENDPOINT_ISOLATION:002" and d["status"] == "ACTIVE"]),
                1,
            )

            # AI gọi tool_room_revert_decision -> CHỈ tạo pending_revert_proposal, KHÔNG tự mở khóa
            captured_sys = []

            def fake_ai_turn(messages, tools=None, **kwargs):
                if messages and messages[0].get("role") == "system":
                    captured_sys.append(messages[0]["content"])
                if not any(m.get("role") == "tool" for m in messages):
                    return {
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [{
                                "function": {
                                    "name": "tool_room_revert_decision",
                                    "arguments": {
                                        "decision_id": "ENDPOINT_ISOLATION:002",
                                        "reason": "AI đề xuất mở cô lập sau rà soát",
                                    },
                                }
                            }],
                        }
                    }
                return {"message": {"role": "assistant", "content": f"Đã tạo đề xuất chờ duyệt cho {dec_before['id']}."}}

            with patch("core.contingency_room.call_ollama", side_effect=fake_ai_turn):
                ok_msg, _, _ = post_room_message("ROOM-0001", {
                    "sender": "SOC Commander",
                    "text": "@ai kiểm tra isolation của 002 và đề xuất gỡ",
                    "case_id": c_net["id"],
                    "ask_ai": True,
                    "async_ai": False,
                })
                self.assertTrue(ok_msg)

            self.assertTrue(captured_sys)
            self.assertIn("ENDPOINT_ISOLATION:002", captured_sys[0])
            self.assertIn(c_ep["id"], captured_sys[0])
            self.assertIn(c_net["id"], captured_sys[0])

            # Agent 002 vẫn đang ISOLATED (LOCKED) và có pending_revert_proposal
            self.assertEqual(STATE["endpoint_containment"]["002"]["isolation_status"], "ISOLATED (LOCKED)")
            live_dec = next(d for d in STATE["tactical_decisions"] if d["id"] == dec_before["id"])
            self.assertEqual(live_dec["status"], "ACTIVE")
            self.assertIsNotNone(live_dec.get("pending_revert_proposal"))
            self.assertIn(c_ep["id"], live_dec["control_cases"])
            self.assertIn(c_net["id"], live_dec["control_cases"])

            # Từ chối đề xuất -> xóa proposal, giữ control ACTIVE
            ok_rej, rej_res, _ = reject_revert_proposal(live_dec["id"], reason="Chưa đủ điều kiện mở khóa")
            self.assertTrue(ok_rej)
            self.assertIsNone(rej_res["decision"].get("pending_revert_proposal"))
            self.assertEqual(STATE["endpoint_containment"]["002"]["isolation_status"], "ISOLATED (LOCKED)")

            # Revert thiếu lý do -> từ chối
            ok_empty, _, msg_empty = revert_tactical_decision(live_dec["id"], reason="   ")
            self.assertFalse(ok_empty)
            self.assertIn("Bắt buộc", msg_empty)

            # Con người xác nhận revert kèm lý do -> mở khóa, ghi audit log & timeline cả 2 Case
            ok_rev, rev_res, _ = revert_tactical_decision(live_dec["id"], reason="Xác minh máy chủ Linux an toàn", actor="Commander")
            self.assertTrue(ok_rev)
            self.assertEqual(rev_res["decision"]["status"], "REVERTED")
            self.assertEqual(STATE["endpoint_containment"]["002"]["isolation_status"], "UNISOLATED (FILE QUARANTINED)")
            self.assertTrue(any(e.get("decision_id") == live_dec["id"] and e.get("action") == "CONTROL_REVERTED" for e in c_ep.get("control_events", [])))
            self.assertTrue(any(e.get("decision_id") == live_dec["id"] and e.get("action") == "CONTROL_REVERTED" for e in c_net.get("control_events", [])))

            # Gọi revert lần 2 -> Idempotent No-Op
            ok_idem, _, msg_idem = revert_tactical_decision(live_dec["id"], reason="Nhấn trùng")
            self.assertTrue(ok_idem)
            self.assertIn("Idempotent", msg_idem)

            # TTL Auto-Expiration -> BLOCK_IP hết hạn tự động unblock & REVERTED
            ok_blk, blk_res, _ = create_and_execute_decision("ROOM-0001", {
                "action_type": "BLOCK_IP",
                "target": "192.168.63.249",
                "reason": "Chặn tạm 60s",
                "ttl_seconds": 60,
            })
            self.assertTrue(ok_blk)
            blk_id = blk_res["decision"]["id"]
            self.assertIn("192.168.63.249", STATE["stats"]["blocked_ips"])
            target_blk = next(d for d in STATE["tactical_decisions"] if d["id"] == blk_id)
            target_blk["expires_at_ts"] = time.time() - 5.0

            ov_ttl = get_contingency_rooms_overview()
            blk_after = next(d for d in ov_ttl["decisions"] if d["id"] == blk_id)
            self.assertEqual(blk_after["status"], "REVERTED")
            self.assertTrue(blk_after.get("expired"))
            self.assertEqual(blk_after.get("reverted_by"), "ttl-scheduler")
            self.assertNotIn("192.168.63.249", STATE["stats"]["blocked_ips"])
            self.assertTrue(any(a["action"] == "CONTROL_EXPIRED" and a["decision_id"] == blk_id for a in STATE["control_audit_logs"]))

    def test_quarantine_file_decision_reconciliation_human_gate_restore_reapply_and_drift(self):
        """Đồng bộ QUARANTINE_FILE (Linux 002 & Windows 003), AI chỉ đề xuất khôi phục, Human Gate -> !restore-file, Reapply -> !quarantine-file, Drift"""
        from tools.wazuh_tools import execute_phase1_fast_containment

        ensure_default_rooms()
        ensure_default_assets()

        dispatched = []

        def fake_dispatch(agent_id, command, arguments=None):
            dispatched.append((agent_id, command, list(arguments or [])))
            return True, f"Wazuh AR '{command}' OK"

        win_file = r"C:\Users\victim2\Downloads\report.exe"
        lin_file = "/var/www/html/fp_script.php"

        with patch("tools.wazuh_tools.dispatch_wazuh_ar", side_effect=fake_dispatch):
            c_win = ingest_alert_into_case({
                "source": "Wazuh FIM",
                "level": 10,
                "title": "FIM Added on victim-windows-10",
                "agent_id": "003",
                "agent_name": "victim-windows-10",
                "victim_ip": "192.168.45.17",
                "file_path": win_file,
                "event_type": "added",
            })["case"]
            execute_phase1_fast_containment(
                agent_id="003",
                agent_name="victim-windows-10",
                victim_ip="192.168.45.17",
                file_path=win_file,
                reason="FIM suspect file on Windows",
                case_id=c_win["id"],
            )
            finalize_case_analysis(
                c_win["id"],
                verdict="FALSE POSITIVE",
                summary_text="Admin report tool",
            )
            attach_case_to_room("ROOM-0001", c_win["id"])

            overview = get_contingency_rooms_overview()
            q_ckey = f"FILE_QUARANTINE:003:{win_file}"
            q_dec = next(
                (d for d in overview["decisions"] if d.get("control_key") == q_ckey and d["status"] == "ACTIVE"),
                None,
            )
            self.assertIsNotNone(q_dec)
            self.assertEqual(q_dec["action_type"], "QUARANTINE_FILE")
            self.assertEqual(q_dec["ttl_seconds"], 0)
            self.assertEqual(q_dec["source_case_id"], c_win["id"])

            assets = get_assets_with_case_counts()
            win_asset = next(a for a in assets if a.get("agent_id") == "003")
            self.assertTrue(
                any(qc["decision_id"] == q_dec["id"] and qc["file_path"] == win_file for qc in win_asset.get("quarantined_file_controls", []))
            )

            # AI calling tool_room_revert_decision ONLY creates proposal (does NOT call !restore-file)
            dispatched.clear()
            with patch(
                "core.contingency_room.call_ollama",
                side_effect=[
                    {
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [{
                                "function": {
                                    "name": "tool_room_revert_decision",
                                    "arguments": {
                                        "decision_id": q_ckey,
                                        "reason": "File la cong cu noi bo hop le (False Positive)",
                                    },
                                }
                            }],
                        }
                    },
                    {"message": {"role": "assistant", "content": f"Da tao de xuat khoi phuc file cho {q_dec['id']}."}},
                ],
            ):
                ok_msg, _, _ = post_room_message("ROOM-0001", {
                    "sender": "SOC Commander",
                    "text": "@ai de xuat khoi phuc file report.exe tren 003",
                    "case_id": c_win["id"],
                    "ask_ai": True,
                    "async_ai": False,
                })
                self.assertTrue(ok_msg)

            self.assertFalse(any(cmd == "!restore-file" for _, cmd, _ in dispatched))
            live_q = next(d for d in STATE["tactical_decisions"] if d["id"] == q_dec["id"])
            self.assertEqual(live_q["status"], "ACTIVE")
            self.assertIsNotNone(live_q.get("pending_revert_proposal"))
            self.assertIn(win_file, STATE["endpoint_containment"]["003"]["quarantined_files"])

            # Human confirms revert -> dispatches !restore-file & updates containment
            ok_rev, rev_res, _ = revert_tactical_decision(
                q_dec["id"],
                reason="Xac minh False Positive, khoi phuc cho IT Ops",
                actor="SOC Commander",
            )
            self.assertTrue(ok_rev)
            self.assertEqual(rev_res["decision"]["status"], "REVERTED")
            self.assertIn(("003", "!restore-file", ["restore", win_file]), dispatched)
            self.assertNotIn(win_file, STATE["endpoint_containment"]["003"]["quarantined_files"])
            self.assertFalse(STATE["endpoint_containment"]["003"]["file_quarantined"])

            # Reapply -> dispatches !quarantine-file & restores ACTIVE control
            dispatched.clear()
            ok_reapply, reapply_res, _ = reapply_tactical_decision(q_dec["id"], reason="Can cach ly lai de quet them")
            self.assertTrue(ok_reapply)
            self.assertEqual(reapply_res["decision"]["status"], "ACTIVE")
            self.assertIn(("003", "!quarantine-file", ["quarantine", win_file]), dispatched)
            self.assertIn(win_file, STATE["endpoint_containment"]["003"]["quarantined_files"])

            # Linux agent manual QUARANTINE_FILE -> transition UNISOLATED (FILE QUARANTINED) -> RESTORED / NORMAL -> Drift test
            ok_lin, lin_res, _ = create_and_execute_decision("ROOM-0001", {
                "action_type": "QUARANTINE_FILE",
                "target": f"002|{lin_file}",
                "reason": "Cach ly script nghi ngo tren Linux",
            })
            self.assertTrue(ok_lin)
            self.assertEqual(lin_res["decision"]["ttl_seconds"], 0)
            ok_rev_lin, _, _ = revert_tactical_decision(lin_res["decision"]["id"], reason="Khoi phuc script Linux")
            self.assertTrue(ok_rev_lin)
            self.assertEqual(STATE["endpoint_containment"]["002"]["isolation_status"], "RESTORED / NORMAL")

            # Drift reconciliation: external removal from quarantined_files marks ACTIVE decision REVERTED
            STATE["endpoint_containment"]["003"]["quarantined_files"].clear()
            ov_drift = get_contingency_rooms_overview()
            q_drifted = next(d for d in ov_drift["decisions"] if d["id"] == q_dec["id"])
            self.assertEqual(q_drifted["status"], "REVERTED")
            self.assertEqual(q_drifted["drift_status"], "DRIFT_FILE_RESTORED")

    def test_wazuh_ar_ttl_never_auto_reverts_only_proposes_for_human_confirm(self):
        """pfSense BLOCK_IP giữ TTL auto-revert 3600s; Wazuh AR mặc định TTL=0 và nếu có TTL hết hạn chỉ tạo pending_revert_proposal chờ người xác nhận."""
        from tools.wazuh_tools import tool_wazuh_endpoint_response

        ensure_default_rooms()
        ensure_default_assets()

        dispatched = []

        def fake_dispatch(agent_id, command, arguments=None):
            dispatched.append((agent_id, command, list(arguments or [])))
            return True, f"Wazuh AR '{command}' OK"

        win_file = r"C:\Users\victim2\Downloads\report_ttl.exe"
        with patch("tools.wazuh_tools.dispatch_wazuh_ar", side_effect=fake_dispatch), \
             patch("tools.firewall_tools.tool_block_firewall_ip", return_value="Blocked OK"), \
             patch("tools.firewall_tools.tool_unblock_firewall_ip", return_value="Unblocked OK"):
            # 1. Chính sách TTL mặc định
            c_ep = ingest_alert_into_case({
                "source": "Wazuh EDR",
                "level": 12,
                "title": "Backdoor on 002",
                "agent_id": "002",
                "agent_name": "ubuntu-web",
                "victim_ip": "192.168.214.10",
            })["case"]
            tool_wazuh_endpoint_response(agent_id="002", action="keep_isolated", reason="Reverse shell", case_id=c_ep["id"])
            finalize_case_analysis(
                c_ep["id"],
                verdict="TRUE POSITIVE",
                summary_text="Isolated 002",
                endpoint_response="Phase 2: Giữ khóa cô lập mạng",
            )
            attach_case_to_room("ROOM-0001", c_ep["id"])

            iso_002 = next(
                d for d in STATE["tactical_decisions"]
                if d.get("control_key") == "ENDPOINT_ISOLATION:002" and d.get("status") == "ACTIVE"
            )
            self.assertEqual(iso_002["ttl_seconds"], 0)
            self.assertIsNone(iso_002.get("expires_at_ts"))

            ok_man_iso, res_man_iso, _ = create_and_execute_decision("ROOM-0001", {
                "action_type": "ISOLATE_ENDPOINT",
                "target": "003",
                "reason": "Cô lập thủ công agent 003",
            })
            self.assertTrue(ok_man_iso)
            self.assertEqual(res_man_iso["decision"]["ttl_seconds"], 0)
            self.assertIsNone(res_man_iso["decision"].get("expires_at_ts"))

            ok_blk, res_blk, _ = create_and_execute_decision("ROOM-0001", {
                "action_type": "BLOCK_IP",
                "target": "192.168.63.245",
                "reason": "Chặn IP tấn công pfSense",
            })
            self.assertTrue(ok_blk)
            blk_id = res_blk["decision"]["id"]
            self.assertEqual(res_blk["decision"]["ttl_seconds"], 3600)
            self.assertIsNotNone(res_blk["decision"].get("expires_at_ts"))

            # 2. ISOLATE_ENDPOINT có TTL=60 khi hết hạn CHỈ tạo pending_revert_proposal, KHÔNG tự mở khóa
            ok_ttl_iso, res_ttl_iso, _ = create_and_execute_decision("ROOM-0001", {
                "action_type": "ISOLATE_ENDPOINT",
                "target": "002",
                "case_id": c_ep["id"],
                "reason": "Đặt thời hạn rà soát 60s",
                "ttl_seconds": 60,
            })
            self.assertTrue(ok_ttl_iso)
            iso_dec_id = res_ttl_iso["decision"]["id"]
            self.assertEqual(iso_dec_id, iso_002["id"])

            live_iso = next(d for d in STATE["tactical_decisions"] if d["id"] == iso_dec_id)
            live_iso["expires_at_ts"] = time.time() - 5.0
            dispatched.clear()

            ov_1 = get_contingency_rooms_overview()
            iso_after_1 = next(d for d in ov_1["decisions"] if d["id"] == iso_dec_id)
            self.assertEqual(iso_after_1["status"], "ACTIVE")
            self.assertEqual(STATE["endpoint_containment"]["002"]["isolation_status"], "ISOLATED (LOCKED)")
            self.assertFalse(any(cmd == "!unisolate-endpoint" for _, cmd, _ in dispatched))
            self.assertIsNotNone(iso_after_1.get("pending_revert_proposal"))
            self.assertEqual(iso_after_1["pending_revert_proposal"]["proposed_by"], "ttl-scheduler")

            prop_audits_1 = [
                a for a in STATE["control_audit_logs"]
                if a.get("action") == "REVERT_PROPOSED" and a.get("decision_id") == iso_dec_id and a.get("actor") == "ttl-scheduler"
            ]
            self.assertEqual(len(prop_audits_1), 1)
            room_1 = next(r for r in ov_1["rooms"] if r["id"] == "ROOM-0001")
            review_msgs_1 = [m for m in room_1.get("messages", []) if m.get("decision_id") == iso_dec_id and "[TTL REVIEW]" in m.get("text", "")]
            self.assertEqual(len(review_msgs_1), 1)

            # Gọi overview lần 2 không được sinh trùng audit/tin nhắn
            ov_2 = get_contingency_rooms_overview()
            prop_audits_2 = [
                a for a in STATE["control_audit_logs"]
                if a.get("action") == "REVERT_PROPOSED" and a.get("decision_id") == iso_dec_id and a.get("actor") == "ttl-scheduler"
            ]
            room_2 = next(r for r in ov_2["rooms"] if r["id"] == "ROOM-0001")
            review_msgs_2 = [m for m in room_2.get("messages", []) if m.get("decision_id") == iso_dec_id and "[TTL REVIEW]" in m.get("text", "")]
            self.assertEqual(len(prop_audits_2), 1)
            self.assertEqual(len(review_msgs_2), 1)

            # Con người từ chối đề xuất -> xóa proposal & expires_at_ts đã qua, giữ ACTIVE, không tự đề xuất lại
            ok_rej, rej_res, _ = reject_revert_proposal(iso_dec_id, reason="Vẫn đang điều tra trên 002")
            self.assertTrue(ok_rej)
            self.assertIsNone(rej_res["decision"].get("pending_revert_proposal"))
            self.assertIsNone(rej_res["decision"].get("expires_at_ts"))
            ov_3 = get_contingency_rooms_overview()
            iso_after_3 = next(d for d in ov_3["decisions"] if d["id"] == iso_dec_id)
            self.assertEqual(iso_after_3["status"], "ACTIVE")
            self.assertIsNone(iso_after_3.get("pending_revert_proposal"))
            self.assertEqual(STATE["endpoint_containment"]["002"]["isolation_status"], "ISOLATED (LOCKED)")

            # 3. QUARANTINE_FILE đặt TTL=60 khi hết hạn KHÔNG gọi !restore-file mà chỉ tạo đề xuất; xác nhận thủ công mới khôi phục
            ok_q, res_q, _ = create_and_execute_decision("ROOM-0001", {
                "action_type": "QUARANTINE_FILE",
                "target": f"003|{win_file}",
                "reason": "Cách ly file nghi vấn 60s rà soát",
                "ttl_seconds": 60,
            })
            self.assertTrue(ok_q)
            q_id = res_q["decision"]["id"]
            live_q = next(d for d in STATE["tactical_decisions"] if d["id"] == q_id)
            live_q["expires_at_ts"] = time.time() - 5.0
            dispatched.clear()

            ov_q = get_contingency_rooms_overview()
            q_after = next(d for d in ov_q["decisions"] if d["id"] == q_id)
            self.assertEqual(q_after["status"], "ACTIVE")
            self.assertFalse(any(cmd == "!restore-file" for _, cmd, _ in dispatched))
            self.assertIn(win_file, STATE["endpoint_containment"]["003"]["quarantined_files"])
            self.assertIsNotNone(q_after.get("pending_revert_proposal"))
            self.assertEqual(q_after["pending_revert_proposal"]["proposed_by"], "ttl-scheduler")

            ok_rev_q, rev_q_res, _ = revert_tactical_decision(
                q_id,
                reason="Con người xác nhận khôi phục sau hết hạn rà soát TTL",
                actor="SOC Commander",
            )
            self.assertTrue(ok_rev_q)
            self.assertEqual(rev_q_res["decision"]["status"], "REVERTED")
            self.assertIn(("003", "!restore-file", ["restore", win_file]), dispatched)
            self.assertNotIn(win_file, STATE["endpoint_containment"]["003"]["quarantined_files"])

            # 4. pfSense BLOCK_IP hết hạn VẪN tự động gỡ chặn như cũ
            live_blk = next(d for d in STATE["tactical_decisions"] if d["id"] == blk_id)
            live_blk["expires_at_ts"] = time.time() - 5.0
            ov_blk = get_contingency_rooms_overview()
            blk_after = next(d for d in ov_blk["decisions"] if d["id"] == blk_id)
            self.assertEqual(blk_after["status"], "REVERTED")
            self.assertTrue(blk_after.get("expired"))
            self.assertEqual(blk_after.get("reverted_by"), "ttl-scheduler")
            self.assertNotIn("192.168.63.245", STATE["stats"]["blocked_ips"])

    def test_decode_base64_supports_powershell_utf16le_and_utf8(self):
        """tool_decode_base64 giải mã sạch cả chuỗi UTF-16LE của PowerShell -EncodedCommand lẫn UTF-8."""
        import base64
        from tools.analysis_tools import tool_decode_base64

        ps_cmd = r"Copy-Item 'C:\LabStaging\lab_beacon.exe' 'C:\Users\victim2\Downloads\invoice_beacon.exe'"
        b64_utf16 = base64.b64encode(ps_cmd.encode("utf-16-le")).decode("ascii")
        res_utf16 = tool_decode_base64(b64_utf16)
        self.assertIn(ps_cmd, res_utf16)
        self.assertNotIn("\x00", res_utf16)

        utf8_cmd = "whoami && id"
        b64_utf8 = base64.b64encode(utf8_cmd.encode("utf-8")).decode("ascii").rstrip("=")
        res_utf8 = tool_decode_base64(b64_utf8)
        self.assertIn(utf8_cmd, res_utf8)

    def test_phase1_kills_before_quarantine_and_infers_executable_name(self):
        """Phase 1 chạy !kill-process trước !quarantine-file; tự suy tên .exe nếu FIM chưa có PID, bỏ qua file không thực thi."""
        from tools.wazuh_tools import execute_phase1_fast_containment

        dispatched = []

        def fake_dispatch(agent_id, command, arguments=None):
            dispatched.append((agent_id, command, list(arguments or [])))
            return True, f"Wazuh AR '{command}' OK"

        win_exe = r"C:\Users\victim2\Downloads\invoice_beacon.exe"
        with patch("tools.wazuh_tools.dispatch_wazuh_ar", side_effect=fake_dispatch):
            res_exe = execute_phase1_fast_containment(
                agent_id="003",
                agent_name="victim-windows-10",
                victim_ip="192.168.45.17",
                file_path=win_exe,
                reason="Running malicious exe",
            )
        self.assertTrue(res_exe["executed"])
        self.assertEqual(res_exe["killed_process"], "invoice_beacon.exe")
        self.assertEqual(
            [cmd for _, cmd, _ in dispatched],
            ["!kill-process", "!quarantine-file", "!isolate-endpoint"],
        )
        self.assertEqual(dispatched[0][2], ["kill", "invoice_beacon.exe"])

        dispatched.clear()
        with patch("tools.wazuh_tools.dispatch_wazuh_ar", side_effect=fake_dispatch):
            res_txt = execute_phase1_fast_containment(
                agent_id="002",
                agent_name="victim-linux-server",
                victim_ip="192.168.214.10",
                file_path="/tmp/static_note.txt",
                reason="Static non-executable file",
            )
        self.assertTrue(res_txt["executed"])
        self.assertIsNone(res_txt["killed_process"])
        self.assertEqual(
            [cmd for _, cmd, _ in dispatched],
            ["!quarantine-file", "!isolate-endpoint"],
        )

    def test_phase1_prioritizes_executable_file_over_protected_parent_process(self):
        """Phase 1 luôn ưu tiên suy diễn tên file .exe để kill, không bị PID powershell.exe (Rule 92203) che mất."""
        from tools.wazuh_tools import execute_phase1_fast_containment

        dispatched = []

        def fake_dispatch(agent_id, command, arguments=None):
            dispatched.append((agent_id, command, list(arguments or [])))
            return True, f"Wazuh AR '{command}' OK"

        with patch("tools.wazuh_tools.dispatch_wazuh_ar", side_effect=fake_dispatch), \
             patch("tools.wazuh_tools.time.sleep") as mock_sleep:
            res = execute_phase1_fast_containment(
                agent_id="003",
                agent_name="victim-windows-10",
                victim_ip="192.168.45.17",
                file_path=r"C:\Users\victim2\Downloads\nc.exe",
                process_name=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                process_id="5908",
                reason="PowerShell dropped nc.exe",
                case_id="CASE-0099",
            )

        self.assertTrue(res["executed"])
        self.assertEqual(res["killed_process"], "nc.exe")
        self.assertEqual(
            [cmd for _, cmd, _ in dispatched],
            ["!kill-process", "!quarantine-file", "!isolate-endpoint"],
        )
        self.assertEqual(dispatched[0][2], ["kill", "nc.exe"])
        mock_sleep.assert_called_once()

    def test_phase1_skips_protected_process_without_executable_and_kills_non_protected_pid(self):
        """Không bắn !kill-process vào tiến trình bảo vệ khi thiếu file .exe, vẫn kill PID tiến trình lạ."""
        from tools.wazuh_tools import execute_phase1_fast_containment

        dispatched = []

        def fake_dispatch(agent_id, command, arguments=None):
            dispatched.append((agent_id, command, list(arguments or [])))
            return True, f"Wazuh AR '{command}' OK"

        with patch("tools.wazuh_tools.dispatch_wazuh_ar", side_effect=fake_dispatch), \
             patch("tools.wazuh_tools.time.sleep") as mock_sleep:
            res_protected = execute_phase1_fast_containment(
                agent_id="003",
                agent_name="victim-windows-10",
                victim_ip="192.168.45.17",
                file_path=None,
                process_name="powershell.exe",
                process_id="5908",
                reason="Suspicious PowerShell PID only",
            )
        self.assertTrue(res_protected["executed"])
        self.assertIsNone(res_protected["killed_process"])
        self.assertEqual([cmd for _, cmd, _ in dispatched], ["!isolate-endpoint"])
        mock_sleep.assert_not_called()

        dispatched.clear()
        with patch("tools.wazuh_tools.dispatch_wazuh_ar", side_effect=fake_dispatch), \
             patch("tools.wazuh_tools.time.sleep"):
            res_custom = execute_phase1_fast_containment(
                agent_id="003",
                agent_name="victim-windows-10",
                victim_ip="192.168.45.17",
                file_path=None,
                process_name="beacon.exe",
                process_id="4200",
                reason="Suspicious custom process PID",
            )
        self.assertTrue(res_custom["executed"])
        self.assertEqual(res_custom["killed_process"], "4200")
        self.assertEqual([cmd for _, cmd, _ in dispatched], ["!kill-process", "!isolate-endpoint"])
        self.assertEqual(dispatched[0][2], ["kill", "4200"])

    def test_extract_hashes_and_metadata_reads_sysmon_target_filename(self):
        """extract_hashes_and_metadata đọc fallback data.win.eventdata.targetFilename cho Sysmon Event ID 11 (92203/92213)."""
        from watchers.tailers import extract_hashes_and_metadata

        sysmon_e11 = {
            "rule": {"id": "92203", "level": 6, "groups": ["sysmon", "sysmon_eid11_detections", "windows"]},
            "data": {
                "win": {
                    "eventdata": {
                        "image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                        "processId": "5908",
                        "targetFilename": r"C:\Users\victim2\Downloads\invoice_beacon.exe",
                    }
                }
            },
        }
        primary_hash, file_hashes, file_path, event_type = extract_hashes_and_metadata(sysmon_e11, "")
        self.assertIsNone(primary_hash)
        self.assertEqual(file_hashes, [])
        self.assertEqual(file_path, r"C:\Users\victim2\Downloads\invoice_beacon.exe")
        self.assertIsNone(event_type)

    def test_windows_sysmon_noise_suppression_and_full_log_extraction(self):
        """Chặn vòng lặp 92043 của Wazuh AR & nhiễu Windows Update 92219, đồng thời giữ nhạy tấn công thật và trích commandLine cho 92057."""
        from watchers.tailers import process_alert_event, last_alert_time

        last_alert_time.clear()

        # 1. Self-triggered Rule 92043 from isolate-endpoint.exe under SYSTEM -> suppressed
        ar_loop_alert = {
            "id": "win-ar-loop-1",
            "rule": {"id": "92043", "level": 10, "groups": ["sysmon", "sysmon_eid1_detections", "windows"]},
            "agent": {"id": "003", "name": "victim-windows-10", "ip": "192.168.45.17"},
            "data": {
                "win": {
                    "eventdata": {
                        "image": r"C:\\Windows\\System32\\netsh.exe",
                        "commandLine": r'\"C:\\Windows\\system32\\netsh.exe\" advfirewall firewall add rule name=\"WazuhIso_Allow_Wazuh_Out\"',
                        "parentImage": r"C:\\Program Files (x86)\\ossec-agent\\active-response\\bin\\isolate-endpoint.exe",
                        "parentUser": r"NT AUTHORITY\\SYSTEM",
                        "user": r"NT AUTHORITY\\SYSTEM",
                        "processId": "5500",
                    }
                }
            },
        }
        with patch("watchers.tailers.threading.Thread") as mock_thread:
            res_ar = process_alert_event(ar_loop_alert)
            self.assertIsNone(res_ar)
            mock_thread.assert_not_called()

        # 2. Real attacker running netsh from cmd.exe as victim2 -> MUST still trigger & populate full_log
        attacker_netsh_alert = {
            "id": "win-atk-netsh-1",
            "rule": {"id": "92043", "level": 10, "groups": ["sysmon", "sysmon_eid1_detections", "windows"]},
            "agent": {"id": "003", "name": "victim-windows-10", "ip": "192.168.45.17"},
            "data": {
                "win": {
                    "eventdata": {
                        "image": r"C:\\Windows\\System32\\netsh.exe",
                        "commandLine": r'\"C:\\Windows\\system32\\netsh.exe\" advfirewall set allprofiles state off',
                        "parentImage": r"C:\\Windows\\System32\\cmd.exe",
                        "parentUser": r"DESKTOP-5KLST79\\victim2",
                        "user": r"DESKTOP-5KLST79\\victim2",
                        "processId": "6100",
                    }
                }
            },
        }
        with patch("watchers.tailers.threading.Thread") as mock_thread:
            res_atk = process_alert_event(attacker_netsh_alert)
            self.assertIsNotNone(res_atk)
            mock_thread.assert_called_once()
            self.assertIn("advfirewall set allprofiles state off", res_atk.full_log)
            self.assertIn("ParentImage=C:\\Windows\\System32\\cmd.exe", res_atk.full_log)

        # 3. Benign Windows Update DLL in SoftwareDistribution\Download by svchost under SYSTEM -> suppressed
        wu_noise_alert = {
            "id": "win-wu-1",
            "rule": {"id": "92219", "level": 6, "groups": ["sysmon", "sysmon_eid11_detections", "windows"]},
            "agent": {"id": "003", "name": "victim-windows-10", "ip": "192.168.45.17"},
            "data": {
                "win": {
                    "eventdata": {
                        "image": r"C:\\Windows\\system32\\svchost.exe",
                        "targetFilename": r"C:\\Windows\\SoftwareDistribution\\Download\\916aee6a\\UpdateAgent.dll",
                        "user": r"NT AUTHORITY\\SYSTEM",
                        "processId": "1192",
                    }
                }
            },
        }
        with patch("watchers.tailers.threading.Thread") as mock_thread:
            res_wu = process_alert_event(wu_noise_alert)
            self.assertIsNone(res_wu)
            mock_thread.assert_not_called()

        # 4. Suspicious DLL drop into C:\Windows\Temp by powershell as victim2 -> MUST still trigger
        evil_dll_alert = {
            "id": "win-evil-dll-1",
            "rule": {"id": "92217", "level": 6, "groups": ["sysmon", "sysmon_eid11_detections", "windows"]},
            "agent": {"id": "003", "name": "victim-windows-10", "ip": "192.168.45.17"},
            "data": {
                "win": {
                    "eventdata": {
                        "image": r"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                        "targetFilename": r"C:\\Windows\\Temp\\evil.dll",
                        "user": r"DESKTOP-5KLST79\\victim2",
                        "processId": "7001",
                    }
                }
            },
        }
        with patch("watchers.tailers.threading.Thread") as mock_thread:
            res_evil_dll = process_alert_event(evil_dll_alert)
            self.assertIsNotNone(res_evil_dll)
            mock_thread.assert_called_once()
            self.assertEqual(res_evil_dll.file_path, r"C:\Windows\Temp\evil.dll")

        # 5. Rule 92057 EncodedCommand (with IP inside commandLine) -> full_log populated, src_ip stays "unknown"
        b64_payload = "RwBlAHQALQBTAGUAcgB2AGkAYwBlAA=="
        enc_cmd_alert = {
            "id": "win-92057-1",
            "full_log": None,
            "rule": {"id": "92057", "level": 12, "groups": ["sysmon", "sysmon_eid1_detections", "windows"]},
            "agent": {"id": "003", "name": "victim-windows-10", "ip": "192.168.45.17"},
            "data": {
                "win": {
                    "eventdata": {
                        "image": r"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                        "commandLine": f'\\"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\\" -EncodedCommand {b64_payload} # 192.168.63.99',
                        "parentImage": r"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                        "user": r"DESKTOP-5KLST79\\victim2",
                        "processId": "3920",
                    }
                }
            },
        }
        with patch("watchers.tailers.threading.Thread") as mock_thread:
            res_enc = process_alert_event(enc_cmd_alert)
            self.assertIsNotNone(res_enc)
            mock_thread.assert_called_once()
            self.assertIn(f"-EncodedCommand {b64_payload}", res_enc.full_log)
            self.assertEqual(res_enc.src_ip, "unknown")
            self.assertIsNone(enc_cmd_alert["full_log"])

    def test_dispatch_wazuh_ar_retry_and_fail_closed(self):
        """dispatch_wazuh_ar retry 1 lần khi timeout tạm thời và trả False thật khi thất bại / 1707 / thiếu token."""
        import requests as req_lib
        from tools.wazuh_tools import dispatch_wazuh_ar

        # 1. Thiếu JWT token -> False (không fail-open)
        with patch("tools.wazuh_tools.get_wazuh_jwt_token", return_value=None), \
             patch("tools.wazuh_tools.time.sleep"):
            ok_tok, msg_tok = dispatch_wazuh_ar("003", "!quarantine-file", ["quarantine", r"C:\Users\victim2\Desktop\nc.exe"])
        self.assertFalse(ok_tok)
        self.assertIn("Không xác thực được", msg_tok)

        # 2. Timeout lần 1, HTTP 200 lần 2 -> True
        ok_resp = MagicMock(status_code=200)
        ok_resp.json.return_value = {"error": 0, "data": {"total_affected_items": 1, "failed_items": []}}
        with patch.dict(os.environ, {"SOC_WAZUH_AR_RETRIES": "1", "SOC_WAZUH_AR_RETRY_DELAY_SEC": "0"}), \
             patch("tools.wazuh_tools.get_wazuh_jwt_token", return_value="jwt-ok"), \
             patch("tools.wazuh_tools.requests.put", side_effect=[req_lib.Timeout("Read timed out"), ok_resp]) as mock_put, \
             patch("tools.wazuh_tools.time.sleep"):
            ok_retry, msg_retry = dispatch_wazuh_ar("003", "!kill-process", ["kill", "nc.exe"])
        self.assertTrue(ok_retry)
        self.assertEqual(mock_put.call_count, 2)
        self.assertIn("đã gửi thực thi", msg_retry)

        # 3. Timeout cả 2 lần -> False
        with patch.dict(os.environ, {"SOC_WAZUH_AR_RETRIES": "1", "SOC_WAZUH_AR_RETRY_DELAY_SEC": "0"}), \
             patch("tools.wazuh_tools.get_wazuh_jwt_token", return_value="jwt-ok"), \
             patch("tools.wazuh_tools.requests.put", side_effect=req_lib.Timeout("Read timed out")) as mock_put:
            ok_to, msg_to = dispatch_wazuh_ar("003", "!quarantine-file", ["quarantine", r"C:\Users\victim2\Desktop\nc.exe"])
        self.assertFalse(ok_to)
        self.assertEqual(mock_put.call_count, 2)
        self.assertIn("Timeout/Kết nối", msg_to)

        # 4. Agent disconnected (1707) -> False ngay, không retry
        resp_1707 = MagicMock(status_code=400)
        resp_1707.json.return_value = {"error": 1, "data": {"total_affected_items": 0, "failed_items": [{"error": {"code": 1707}}]}}
        with patch.dict(os.environ, {"SOC_WAZUH_AR_RETRIES": "1", "SOC_WAZUH_AR_RETRY_DELAY_SEC": "0"}), \
             patch("tools.wazuh_tools.get_wazuh_jwt_token", return_value="jwt-ok"), \
             patch("tools.wazuh_tools.requests.put", return_value=resp_1707) as mock_put:
            ok_disc, msg_disc = dispatch_wazuh_ar("003", "!isolate-endpoint", ["temp-isolate", "192.168.45.17"])
        self.assertFalse(ok_disc)
        self.assertEqual(mock_put.call_count, 1)
        self.assertIn("1707", msg_disc)

    def test_phase1_fail_closed_and_honest_preventive_log_wording(self):
        """Phase 1 không báo cách ly/kill giả khi API timeout và phân biệt log phòng ngừa .exe vs PID thật."""
        from tools.wazuh_tools import execute_phase1_fast_containment

        STATE["endpoint_containment"].clear()
        STATE["reasoning_stream"].clear()

        # 1. Toàn bộ lệnh AR fail -> executed=False, isolation_status=FAILED, log WARNING (không log ACTION)
        with patch("tools.wazuh_tools.dispatch_wazuh_ar", return_value=(False, "Lỗi Wazuh AR (Timeout/Kết nối): Read timed out")), \
             patch("tools.wazuh_tools.time.sleep"):
            res_fail = execute_phase1_fast_containment(
                agent_id="003",
                agent_name="victim-windows-10",
                victim_ip="192.168.45.17",
                file_path=r"C:\Users\victim2\Desktop\nc.exe",
                reason="Test API timeout",
                case_id="CASE-9001",
            )
        self.assertFalse(res_fail["executed"])
        self.assertFalse(res_fail["file_quarantined"])
        self.assertIsNone(res_fail["quarantined_file"])
        self.assertIsNone(res_fail["killed_process"])
        self.assertEqual(res_fail["isolation_status"], "FAILED")
        self.assertEqual(len(res_fail["failed_steps"]), 3)
        self.assertEqual(STATE["endpoint_containment"]["003"]["quarantined_files"], [])
        self.assertEqual(STATE["endpoint_containment"]["003"]["killed_processes"], [])
        stream = list(STATE["reasoning_stream"])
        self.assertTrue(any(e["type"] == "WARNING" and "CONTAIN FAILED" in e["message"] for e in stream))
        self.assertFalse(any(e["type"] == "ACTION" for e in stream))

        # 2. Thành công thả tĩnh nc.exe (không có PID) -> log 'kiểm tra/dừng phòng ngừa'
        STATE["endpoint_containment"].clear()
        STATE["reasoning_stream"].clear()
        with patch("tools.wazuh_tools.dispatch_wazuh_ar", return_value=(True, "OK")), \
             patch("tools.wazuh_tools.time.sleep"):
            res_static = execute_phase1_fast_containment(
                agent_id="003",
                agent_name="victim-windows-10",
                victim_ip="192.168.45.17",
                file_path=r"C:\Users\victim2\Desktop\nc.exe",
                reason="Static nc.exe drop",
                case_id="CASE-9002",
            )
        self.assertTrue(res_static["executed"])
        action_msgs_static = [e["message"] for e in STATE["reasoning_stream"] if e["type"] == "ACTION"]
        self.assertTrue(any("kiểm tra/dừng phòng ngừa 'nc.exe'" in m for m in action_msgs_static))
        self.assertFalse(any("dừng tiến trình 'nc.exe'" in m for m in action_msgs_static))

        # 3. Thành công có PID thực thi -> log 'dừng tiến trình'
        STATE["endpoint_containment"].clear()
        STATE["reasoning_stream"].clear()
        with patch("tools.wazuh_tools.dispatch_wazuh_ar", return_value=(True, "OK")), \
             patch("tools.wazuh_tools.time.sleep"):
            res_pid = execute_phase1_fast_containment(
                agent_id="003",
                agent_name="victim-windows-10",
                victim_ip="192.168.45.17",
                file_path=r"C:\Users\victim2\Downloads\beacon.exe",
                process_name="beacon.exe",
                process_id="4455",
                reason="Active beacon",
                case_id="CASE-9003",
            )
        self.assertTrue(res_pid["executed"])
        action_msgs_pid = [e["message"] for e in STATE["reasoning_stream"] if e["type"] == "ACTION"]
        self.assertTrue(any("dừng tiến trình '4455'" in m for m in action_msgs_pid))

    def test_phase2_and_human_gate_fail_closed_when_ar_fails(self):
        """Phase 2 release/keep_isolated và Human Gate revert không lật trạng thái giả khi Wazuh AR lỗi."""
        from core.contingency_room import revert_tactical_decision
        from tools.wazuh_tools import tool_wazuh_endpoint_response

        reset_safety_rate_limits()
        STATE["endpoint_containment"].clear()
        STATE["tactical_decisions"].clear()
        STATE["contingency_rooms"].clear()

        STATE["endpoint_containment"]["003"] = {
            "agent_id": "003",
            "agent_name": "victim-windows-10",
            "victim_ip": "192.168.45.17",
            "phase": "PHASE_2_COMPLETED",
            "isolation_status": "ISOLATED (LOCKED)",
            "file_quarantined": True,
            "quarantined_file": r"C:\Users\victim2\Downloads\nc.exe",
            "quarantined_files": [r"C:\Users\victim2\Downloads\nc.exe"],
            "killed_processes": [],
        }
        STATE["contingency_rooms"].append({"id": "ROOM-0001", "name": "Room 1", "messages": [], "case_ids": []})
        STATE["tactical_decisions"].append({
            "id": "DEC-9001",
            "control_key": "ENDPOINT_ISOLATION:003",
            "room_id": "ROOM-0001",
            "case_id": "CASE-9001",
            "source_case_id": "CASE-9001",
            "action_type": "ISOLATE_ENDPOINT",
            "target": "003",
            "status": "ACTIVE",
            "reversible": True,
            "control_cases": ["CASE-9001"],
            "audit_trail": [],
        })

        with patch("tools.wazuh_tools.dispatch_wazuh_ar", return_value=(False, "Lỗi Wazuh AR (Timeout/Kết nối): Read timed out")):
            rel_res = tool_wazuh_endpoint_response(
                agent_id="003",
                action="release_isolation",
                reason="Test unisolate fail",
                caller="commander",
            )
            self.assertTrue(rel_res.startswith("Lỗi Wazuh AR"))
            self.assertEqual(STATE["endpoint_containment"]["003"]["isolation_status"], "ISOLATED (LOCKED)")

            keep_res = tool_wazuh_endpoint_response(
                agent_id="003",
                action="keep_isolated",
                reason="Test keep fail",
                caller="system",
            )
            self.assertTrue(keep_res.startswith("Lỗi Wazuh AR"))

            ok_rev, dec_obj, rev_msg = revert_tactical_decision(
                "DEC-9001",
                reason="Human Gate unisolate attempt",
                actor="SOC Commander",
            )
            self.assertFalse(ok_rev)
            self.assertEqual(dec_obj, {})
            self.assertEqual(STATE["tactical_decisions"][0]["status"], "ACTIVE")
            self.assertIn("Lỗi Wazuh AR", rev_msg)
            self.assertEqual(STATE["endpoint_containment"]["003"]["isolation_status"], "ISOLATED (LOCKED)")


if __name__ == "__main__":
    unittest.main()
