"""Unit Tests for Linux Runtime FIM Noise Exclusion & Endpoint Confirmation Bias Fixes."""

import os
import sys
import unittest
from collections import deque
from unittest.mock import patch

os.environ["SOC_DISABLE_STATE_PERSISTENCE"] = "1"

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
AGENT_DIR = os.path.join(REPO_ROOT, "agent")
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

from core.case_manager import finalize_case_analysis, ingest_alert_into_case  # noqa: E402
from core.controller import replay_case_alerts, run_agent_loop  # noqa: E402
from core.models import EMPTY_FILE_HASHES, is_empty_file_hash  # noqa: E402
from core.parsers import parse_verdict  # noqa: E402
from core.safety_gate import reset_safety_rate_limits  # noqa: E402
from tools.threat_intel_tools import TI_CACHE, tool_check_file_hash  # noqa: E402
from watchers.tailers import last_alert_time, process_alert_event  # noqa: E402
from web.state import STATE, get_agent_memory_context  # noqa: E402


EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
EMPTY_SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
EMPTY_MD5 = "d41d8cd98f00b204e9800998ecf8427e"
EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"


class TestFimNoiseAndBiasFixes(unittest.TestCase):
    def setUp(self):
        reset_safety_rate_limits()
        last_alert_time.clear()
        TI_CACHE.clear()
        STATE["cases"] = []
        STATE["parent_incidents"] = []
        STATE["assets"] = []
        STATE["contingency_rooms"] = []
        STATE["tactical_decisions"] = []
        STATE["endpoint_containment"] = {}
        STATE["agent_ip_registry"] = {}
        STATE["control_audit_logs"] = []
        STATE["guardrail_events"] = []
        STATE["decisions"] = deque(maxlen=30)
        STATE["reasoning_stream"] = deque(maxlen=50)
        STATE["stats"].update(
            {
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
        )

    def test_linux_ossec_conf_ignores_runtime_sandbox_dirs_and_wal_while_keeping_home(self):
        conf_path = os.path.join(REPO_ROOT, "client-settings", "victim-linux-server", "ossec.conf")
        with open(conf_path, "r", encoding="utf-8") as f:
            content = f.read()

        self.assertIn('<directories check_all="yes" realtime="yes" report_changes="yes">/tmp,/var/tmp,/home</directories>', content)
        self.assertIn(r'<ignore type="sregex">^/home/[^/]+/(snap|\.cache|\.local|\.config|\.mozilla)/</ignore>', content)
        self.assertIn(r'<ignore type="sregex">(-wal|-shm|-journal|\.baklz4|\.jsonlz4)$</ignore>', content)

    def test_empty_file_hash_helper_and_ti_short_circuit(self):
        self.assertEqual(len(EMPTY_FILE_HASHES), 3)
        self.assertTrue(is_empty_file_hash(EMPTY_SHA256))
        self.assertTrue(is_empty_file_hash(EMPTY_SHA256.upper()))
        self.assertTrue(is_empty_file_hash(EMPTY_SHA1))
        self.assertTrue(is_empty_file_hash(EMPTY_MD5))
        self.assertFalse(is_empty_file_hash(EICAR_MD5))
        self.assertFalse(is_empty_file_hash("not-a-hash"))

        with patch("tools.threat_intel_tools.requests.get") as mock_get, \
             patch("tools.threat_intel_tools.query_misp_internal") as mock_misp:
            res = tool_check_file_hash(EMPTY_SHA256)
            mock_get.assert_not_called()
            mock_misp.assert_not_called()

        self.assertIn("Verdict: UNKNOWN", res)
        self.assertIn("0 byte", res)
        self.assertNotIn(f"hash:{EMPTY_SHA256}", TI_CACHE)

    def test_case_manager_ignores_empty_hash_for_novelty_and_fp_split(self):
        first = ingest_alert_into_case(
            {
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 5,
                "title": "File added to the system.",
                "agent_id": "002",
                "agent": "victim-linux-server",
                "victim_ip": "192.168.214.10",
                "file_path": "/tmp/empty_a.tmp",
                "primary_hash": EMPTY_SHA256,
            },
            now_ts=1700000000.0,
        )
        case_obj = first["case"]
        self.assertEqual(case_obj["seen_hashes"], [])
        case_obj["verdict"] = "FALSE POSITIVE"
        case_obj["slm_calls"] = 1

        # Second alert with same rule but empty hash (MD5/SHA1/SHA256) should NOT split FP case or re-trigger SLM
        second = ingest_alert_into_case(
            {
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 5,
                "title": "File added to the system.",
                "agent_id": "002",
                "agent": "victim-linux-server",
                "victim_ip": "192.168.214.10",
                "file_path": "/tmp/empty_b.tmp",
                "primary_hash": EMPTY_MD5,
            },
            now_ts=1700000020.0,
        )
        self.assertEqual(second["case"]["id"], case_obj["id"])
        self.assertFalse(second["should_call_slm"])
        self.assertEqual(case_obj["seen_hashes"], [])

        # Non-empty new hash MUST still count as novelty and trigger SLM
        third = ingest_alert_into_case(
            {
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 5,
                "title": "File added to the system.",
                "agent_id": "002",
                "agent": "victim-linux-server",
                "victim_ip": "192.168.214.10",
                "file_path": "/tmp/payload.bin",
                "primary_hash": EICAR_MD5,
            },
            now_ts=1700000040.0,
        )
        self.assertTrue(third["should_call_slm"])
        self.assertIn(EICAR_MD5, third["case"]["seen_hashes"])

    def test_memory_context_prevents_endpoint_true_positive_confirmation_bias(self):
        STATE["cases"].append(
            {
                "id": "CASE-0001",
                "domain": "ENDPOINT",
                "agent_id": "002",
                "status": "OPEN",
                "verdict": "TRUE POSITIVE",
                "severity": "CRITICAL",
                "alert_count": 5,
                "victim_ips": ["192.168.214.10"],
            }
        )
        STATE["decisions"].appendleft(
            {
                "time": "09:00:00",
                "verdict": "TRUE POSITIVE",
                "title": "EICAR Malware Drop",
                "agent_id": "002",
                "file_path": "/tmp/eicar.com",
                "primary_hash": EICAR_MD5,
            }
        )

        # Unrelated new file/hash on Agent 002 must NOT receive TRUE POSITIVE verdict bias
        unrelated_mem = get_agent_memory_context(
            src_ip="unknown",
            agent_id="002",
            file_path="/home/server/Documents/notes.txt",
            primary_hash="a" * 64,
            case_id="CASE-0001",
        )
        self.assertIn("[Case Memory] Case CASE-0001 (ENDPOINT)", unrelated_mem)
        self.assertNotIn("Verdict hiện tại: TRUE POSITIVE", unrelated_mem)
        self.assertIn("KHÔNG suy diễn từ verdict của tệp khác", unrelated_mem)
        self.assertNotIn("[Incident History Memory]", unrelated_mem)
        self.assertNotIn("EICAR Malware Drop", unrelated_mem)

        # Matching file_path on same agent SHOULD still recall specific file history
        same_file_mem = get_agent_memory_context(
            src_ip="unknown",
            agent_id="002",
            file_path="/tmp/eicar.com",
            primary_hash="b" * 64,
            case_id="CASE-0001",
        )
        self.assertIn("[Incident History Memory]", same_file_mem)
        self.assertIn("EICAR Malware Drop", same_file_mem)

        # NETWORK case memory must remain unchanged
        STATE["cases"].append(
            {
                "id": "CASE-0002",
                "domain": "NETWORK",
                "src_ip": "192.168.63.140",
                "status": "OPEN",
                "verdict": "TRUE POSITIVE",
                "severity": "HIGH",
                "alert_count": 3,
                "victim_ips": ["192.168.214.10"],
            }
        )
        net_mem = get_agent_memory_context(src_ip="192.168.63.140", case_id="CASE-0002")
        self.assertIn("Verdict hiện tại: TRUE POSITIVE", net_mem)

    def test_controller_uses_neutral_endpoint_prompt_and_skips_vt_on_empty_hash(self):
        captured_messages = []

        def fake_ollama(messages, tools=None):
            captured_messages.extend(messages)
            return {
                "content": (
                    "- Phan quyet: UNKNOWN\n"
                    "- MITRE ATT&CK: T1565.001 - Stored Data Manipulation\n"
                    "- Threat Intelligence: Tep rong 0 byte\n"
                    "- Nguyen nhan & Bien phap: Canh bao thay doi tep rong khong co tien trinh bat thuong."
                ),
                "tool_calls": [],
            }

        with patch("core.controller.call_ollama", side_effect=fake_ollama), \
             patch("core.controller.tool_check_file_hash") as mock_hash_ti, \
             patch("core.controller.save_persistent_state"):
            run_agent_loop(
                {
                    "source": "Wazuh FIM (syscheck)",
                    "rule_id": "550",
                    "level": 7,
                    "title": "Integrity checksum changed.",
                    "agent": "victim-linux-server",
                    "agent_id": "002",
                    "src_ip": "unknown",
                    "dest_ip": "unknown",
                    "agent_ip": "192.168.214.10",
                    "victim_ip": "192.168.214.10",
                    "file_path": "/home/server/Documents/empty_test.txt",
                    "event_type": "modified",
                    "primary_hash": EMPTY_SHA256,
                    "mitre": ["T1565.001 - Stored Data Manipulation"],
                    "full_log": "File '/home/server/Documents/empty_test.txt' modified",
                }
            )

        mock_hash_ti.assert_not_called()
        self.assertGreaterEqual(len(captured_messages), 2)
        sys_prompt = captured_messages[0]["content"]
        self.assertIn("EVIDENCE-BASED RUBRIC", sys_prompt)
        self.assertIn("T1565.001", sys_prompt)
        self.assertIn("TUYET DOI KHONG suy dien TRUE POSITIVE", sys_prompt)
        self.assertEqual(STATE["decisions"][0]["verdict"], "UNKNOWN")

    def test_parse_verdict_handles_markdown_table_and_rubric_headings_case_0067(self):
        ti_unknown = (
            "[TI Hash] Hash chua tung xuat hien tren CIRCL/HybridAnalysis/VT va MISP (404 Not Found). "
            "Verdict: UNKNOWN | [TI Hash] Khong the hoan tat tra cuu TI. Status: TI_ERROR / UNKNOWN"
        )
        # CASE-0067 Run #1: Section 2 rubric headings + Section 4 Markdown conclusion table
        case_0067_run1 = (
            "## PHÂN TÍCH CASE CASE-0067\n\n"
            "### 2. ĐÁNH GIÁ THEO BẢNG CHUNG (EVIDENCE-BASED RUBRIC)\n\n"
            "#### ✅ TRUE POSITIVE TIÊU CHÍ:\n"
            "- ❌ Không có verdict MALICIOUS từ Threat Intel\n"
            "- ❌ Không có process_name (null)\n\n"
            "#### ✅ FALSE POSITIVE TIÊU CHÍ:\n"
            "- ✅ File thuộc thư mục `.cache` - hợp lệ cho hệ thống desktop\n\n"
            "### 4. KẾT LUẬN\n\n"
            "| Phân quyet | MITRE ATT&CK | Threat Intelligence | Nguyên nhân & Biện pháp |\n"
            "|------------|---------------|---------------------|------------------------|\n"
            "| **FALSE POSITIVE** | T1565.001 (không xác nhận) | UNKNOWN/404 Not Found | Thay đổi checksum file cache hợp lệ. |\n\n"
            "**HÀNH ĐỘNG ĐỀ XUẤT:**\n"
            "- ✅ **KHÔNG** thực thi `tool_wazuh_endpoint_response`\n"
        )
        self.assertEqual(
            parse_verdict(case_0067_run1, is_fim=True, ti_summary=ti_unknown),
            "FALSE POSITIVE",
        )

        # CASE-0067 Run #4: explicit Phân quyet followed by prose containing 'quyết định' and 'UNKNOWN'
        case_0067_run4 = (
            "## KẾT LUẬN CUỐI CÙNG\n\n"
            "- **Phân quyet:** FALSE POSITIVE\n"
            "- **MITRE ATT&CK:** T1565.001 - Stored Data Manipulation (KHÔNG XÁC NHẬN)\n"
            "- **Threat Intelligence:** UNKNOWN (Hash không có trong TI databases)\n"
            "- **Nguyên nhân & Biện pháp:** FIM alert với hash UNKNOWN và process_name null - "
            "KHÔNG đủ bằng chứng để xác nhận malicious activity. Theo dõi tiếp tục, thu thập thêm context trước khi quyết định hành động.\n"
        )
        self.assertEqual(
            parse_verdict(case_0067_run4, is_fim=True, ti_summary=ti_unknown),
            "FALSE POSITIVE",
        )

    def test_parse_verdict_ignores_prose_negations_history_tables_and_truncated_thinking(self):
        # CASE-0052: Explicit FALSE POSITIVE followed by prose saying 'phân loại TRUE POSITIVE'
        case_0052 = (
            "### 5. KẾT LUẬN CHÍNH THỨC\n\n"
            "Phan quyet: FALSE POSITIVE\n"
            "Threat Intelligence: UNKNOWN - Hash không có trong database TI (404 Not Found)\n"
            "- Không đủ bằng chứng để phân loại TRUE POSITIVE theo rubric evidence-based\n"
        )
        self.assertEqual(parse_verdict(case_0052, is_fim=True), "FALSE POSITIVE")

        # CASE-0053: Parenthetical explanation referencing TRUE POSITIVE on the same conclusion line
        case_0053 = (
            "│ PHÂN QUYẾT: UNKNOWN (không đủ bằng chứng để xác nhận TRUE POSITIVE) │\n"
        )
        self.assertEqual(parse_verdict(case_0053, is_fim=True), "UNKNOWN")

        # CASE-0055 Run #1: Horizontal Markdown table with UNKNOWN and negation reasoning in later column
        case_0055_table = (
            "| Phân quyet | MITRE ATT&CK | Threat Intelligence | Lý do |\n"
            "|------------|--------------|---------------------|-------|\n"
            "| **UNKNOWN** | T1105 - Ingress Tool Transfer | Không có hash | chưa đủ căn cứ TRUE POSITIVE. |\n"
        )
        self.assertEqual(parse_verdict(case_0055_table, is_fim=True), "UNKNOWN")

        # CASE-0055 Run #2: Incident History table containing an earlier TRUE POSITIVE + final FALSE POSITIVE box
        case_0055_hist = (
            "### C. Lịch sử Incident (Incident History Memory)\n"
            "| Thời gian | Rule | Verdict | Ghi chú |\n"
            "|------------|------|---------|---------|\n"
            "| 07:33:40 | Netsh used to add firewall rule | FALSE POSITIVE | - |\n"
            "| 02:42:10 | Netsh used to add firewall rule | TRUE POSITIVE | Có payload độc hại |\n\n"
            "## 5. KẾT LUẬN (VERDICT)\n"
            "│  PHÂN QUYẾT: FALSE POSITIVE                                     │\n"
        )
        self.assertEqual(parse_verdict(case_0055_hist, is_fim=True), "FALSE POSITIVE")

        # CASE-0063: Truncated Thinking Process with no conclusion section must NOT turn into TRUE POSITIVE
        case_0063_thinking = (
            "Thinking Process:\n"
            "* Previous History: There was a TRUE POSITIVE for UpdateAgent.dll before.\n"
            "* Decision: Since file_hashes is null, I cannot confirm TRUE POSITIVE.\n"
        )
        self.assertEqual(parse_verdict(case_0063_thinking, is_fim=True), "UNKNOWN")

        # Valid TRUE POSITIVE cases must continue to parse cleanly
        self.assertEqual(parse_verdict("Phan quyet: TRUE POSITIVE\nConfirmed C2.", is_fim=True), "TRUE POSITIVE")
        self.assertEqual(
            parse_verdict(
                "| Phân quyet | MITRE ATT&CK |\n|---|---|\n| **TRUE POSITIVE** | T1059 |\n",
                is_fim=True,
            ),
            "TRUE POSITIVE",
        )
        self.assertEqual(parse_verdict("Phan quyet: SUSPICIOUS", has_blocked_ip=True), "TRUE POSITIVE")

    def test_replay_case_alerts_resets_stale_verdict_history_and_recomputes_severity(self):
        ingested = ingest_alert_into_case(
            {
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "550",
                "level": 7,
                "title": "Integrity checksum changed.",
                "agent": "victim-linux-server",
                "agent_id": "002",
                "src_ip": "unknown",
                "agent_ip": "192.168.214.10",
                "victim_ip": "192.168.214.10",
                "file_path": "/home/server/Documents/sample.txt",
                "event_type": "modified",
                "primary_hash": EMPTY_SHA256,
            },
            now_ts=1700001000.0,
        )
        case_obj = ingested["case"]
        case_id = case_obj["id"]

        # Pollute case with an erroneous initial TRUE POSITIVE -> severity escalates to HIGH
        finalize_case_analysis(case_id, verdict="TRUE POSITIVE", summary_text="Erroneous parse")
        self.assertEqual(case_obj["verdict"], "TRUE POSITIVE")
        self.assertEqual(case_obj["severity"], "HIGH")

        # Normal incremental finalize (without reset) still enforces Worst-Verdict
        finalize_case_analysis(case_id, verdict="FALSE POSITIVE", summary_text="Incremental FP")
        self.assertEqual(case_obj["verdict"], "TRUE POSITIVE")
        self.assertEqual(case_obj["verdict_history"], ["TRUE POSITIVE", "FALSE POSITIVE"])

        # Replay AI must reset stale verdict_history and recompute severity downward (HIGH -> MEDIUM for level=7)
        with patch(
            "core.controller.call_ollama",
            return_value={
                "message": {
                    "role": "assistant",
                    "content": "- Phan quyet: FALSE POSITIVE\n- Nguyen nhan & Bien phap: Tep hop le.",
                }
            },
        ), patch("core.controller.save_persistent_state"), patch("core.case_manager.save_persistent_state"):
            replayed = replay_case_alerts(case_id)

        self.assertEqual(replayed, 1)
        self.assertEqual(case_obj["verdict"], "FALSE POSITIVE")
        self.assertEqual(case_obj["verdict_history"], ["FALSE POSITIVE"])
        self.assertEqual(case_obj["severity"], "MEDIUM")
        self.assertTrue(any("Replay AI" in r for r in case_obj.get("escalation_reasons", [])))

    def test_tailer_ignores_linux_dot_cache_fim_noise(self):
        cache_alert = {
            "id": "fim-cache-550",
            "rule": {
                "id": "550",
                "level": 7,
                "description": "Integrity checksum changed.",
                "groups": ["ossec", "syscheck"],
            },
            "agent": {
                "id": "002",
                "name": "victim-linux-server",
                "ip": "192.168.214.10",
            },
            "syscheck": {
                "path": "/home/server/.cache/lxqt-notificationd/unattended.list",
                "event": "modified",
                "sha256_after": "62cebb0bcbc82b13f9ee7bc88497b619f68ee0aae54b19d3bbaa850af172d908",
            },
        }
        normal_alert = {
            "id": "fim-doc-550",
            "rule": {
                "id": "550",
                "level": 7,
                "description": "Integrity checksum changed.",
                "groups": ["ossec", "syscheck"],
            },
            "agent": {
                "id": "002",
                "name": "victim-linux-server",
                "ip": "192.168.214.10",
            },
            "syscheck": {
                "path": "/home/server/Documents/script.sh",
                "event": "modified",
                "sha256_after": "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267",
            },
        }

        with patch("watchers.tailers.threading.Thread") as mock_thread:
            res_ignored = process_alert_event(cache_alert, is_historical=False)
            self.assertIsNone(res_ignored)
            self.assertFalse(mock_thread.called)

            res_kept = process_alert_event(normal_alert, is_historical=False)
            self.assertIsNotNone(res_kept)
            self.assertEqual(res_kept.file_path, "/home/server/Documents/script.sh")
            self.assertTrue(mock_thread.called)


if __name__ == "__main__":
    unittest.main()
