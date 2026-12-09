"""Unit Tests for Linux Runtime FIM Noise Exclusion & Endpoint Confirmation Bias Fixes."""

import os
import sys
import time
import unittest
from collections import deque
from unittest.mock import patch

os.environ["SOC_DISABLE_STATE_PERSISTENCE"] = "1"

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
AGENT_DIR = os.path.join(REPO_ROOT, "agent")
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

from core.case_manager import close_expired_cases, finalize_case_analysis, ingest_alert_into_case  # noqa: E402
from core.controller import replay_case_alerts, run_agent_loop  # noqa: E402
from core.models import EMPTY_FILE_HASHES, is_empty_file_hash  # noqa: E402
from core.parsers import extract_ti_summary, parse_verdict  # noqa: E402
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

    def test_mixed_tp_and_unknown_preserves_tp_summary_accumulates_ti_and_replays_cleanly(self):
        nc_hash = "e8fbec25db4f9d95b5e8f41cca51a4b32be8674a4dea7a45b6f7aeb22dbc38db"
        unk_hash = "4a04416af039741046254f4365a9d1caa6432812da29215586ba6fa915765250"

        r1 = ingest_alert_into_case(
            {
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 5,
                "title": "File added to the system.",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "src_ip": "unknown",
                "agent_ip": "192.168.45.17",
                "victim_ip": "192.168.45.17",
                "file_path": r"c:\users\victim2\desktop\nc.exe",
                "event_type": "added",
                "primary_hash": nc_hash,
            },
            now_ts=1700002000.0,
        )
        case_obj = r1["case"]
        case_id = case_obj["id"]
        finalize_case_analysis(
            case_id,
            verdict="TRUE POSITIVE",
            ti_summary="[TI Hash] CIRCL KnownMalicious (malshare.com). Verdict: MALICIOUS",
            summary_text="- Phan quyet: TRUE POSITIVE\n- Nguyen nhan: Phat hien nc.exe doc hai.",
            endpoint_response="Phase 1 + Phase 2 release_isolation",
            alert_id=r1["alert_id"],
            file_path=r"c:\users\victim2\desktop\nc.exe",
            primary_hash=nc_hash,
            alert_title="File added to the system.",
        )

        r2 = ingest_alert_into_case(
            {
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 5,
                "title": "File added to the system.",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "src_ip": "unknown",
                "agent_ip": "192.168.45.17",
                "victim_ip": "192.168.45.17",
                "file_path": r"c:\users\victim2\downloads\malware.exe",
                "event_type": "added",
                "primary_hash": unk_hash,
            },
            now_ts=1700002090.0,
        )
        self.assertTrue(r2["should_call_slm"])
        finalize_case_analysis(
            case_id,
            verdict="UNKNOWN",
            ti_summary="[TI Hash] Hash chua tung xuat hien tren CIRCL/HybridAnalysis/VT va MISP (404 Not Found). Verdict: UNKNOWN",
            summary_text="- Phan quyet: UNKNOWN\n- Nguyen nhan: malware.exe chua co bang chung doc hai.",
            alert_id=r2["alert_id"],
            file_path=r"c:\users\victim2\downloads\malware.exe",
            primary_hash=unk_hash,
            alert_title="File added to the system.",
        )

        self.assertEqual(case_obj["verdict"], "TRUE POSITIVE")
        self.assertIn("nc.exe doc hai", case_obj["summary"])
        self.assertNotIn("malware.exe chua co bang chung", case_obj["summary"])
        self.assertIn("CIRCL KnownMalicious", case_obj["ti_summary"])
        self.assertIn("404 Not Found", case_obj["ti_summary"])
        self.assertEqual(len(case_obj["analysis_history"]), 2)
        self.assertEqual([h["verdict"] for h in case_obj["analysis_history"]], ["TRUE POSITIVE", "UNKNOWN"])
        self.assertEqual(case_obj["incident_alerts"][0]["ai_verdict"], "TRUE POSITIVE")
        self.assertEqual(case_obj["incident_alerts"][1]["ai_verdict"], "UNKNOWN")

        def replay_ti(file_hash):
            if file_hash == nc_hash:
                return "[TI Hash] CIRCL KnownMalicious (malshare.com). Verdict: MALICIOUS"
            return "[TI Hash] Hash chua tung xuat hien tren CIRCL/HybridAnalysis/VT va MISP (404 Not Found). Verdict: UNKNOWN"

        call_idx = {"n": 0}

        def replay_llm(messages, tools=None):
            call_idx["n"] += 1
            if call_idx["n"] == 1:
                return {"message": {"role": "assistant", "content": "- Phan quyet: TRUE POSITIVE\n- Nguyen nhan: nc.exe replay doc hai."}}
            return {"message": {"role": "assistant", "content": "- Phan quyet: UNKNOWN\n- Nguyen nhan: malware.exe replay unknown."}}

        with patch("core.controller.tool_check_file_hash", side_effect=replay_ti), \
             patch("core.controller.validate_target_agent", return_value=(False, "unit_test")), \
             patch("core.controller.call_ollama", side_effect=replay_llm), \
             patch("core.controller.save_persistent_state"), \
             patch("core.case_manager.save_persistent_state"):
            replayed = replay_case_alerts(case_id)

        self.assertEqual(replayed, 2)
        self.assertEqual(case_obj["verdict"], "TRUE POSITIVE")
        self.assertIn("nc.exe replay doc hai", case_obj["summary"])
        self.assertEqual(len(case_obj["analysis_history"]), 2)
        self.assertIn("CIRCL KnownMalicious", case_obj["ti_summary"])
        self.assertIn("404 Not Found", case_obj["ti_summary"])

    def test_endpoint_uses_shorter_idle_timeout_than_network(self):
        t0 = 1700010000.0
        ep_res = ingest_alert_into_case(
            {
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 5,
                "title": "File added.",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "src_ip": "unknown",
                "victim_ip": "192.168.45.17",
                "file_path": r"C:\Users\victim2\Downloads\a.bin",
                "primary_hash": "a" * 64,
            },
            now_ts=t0,
        )
        net_res = ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 7,
                "title": "Nmap scan",
                "src_ip": "192.168.63.140",
                "victim_ip": "192.168.214.10",
            },
            now_ts=t0,
        )

        closed_at_700s = close_expired_cases(now_ts=t0 + 700.0)
        self.assertEqual(closed_at_700s, 1)
        self.assertEqual(ep_res["case"]["status"], "CLOSED")
        self.assertEqual(net_res["case"]["status"], "OPEN")

        closed_at_1900s = close_expired_cases(now_ts=t0 + 1900.0)
        self.assertEqual(closed_at_1900s, 1)
        self.assertEqual(net_res["case"]["status"], "CLOSED")

    def test_novelty_file_process_and_burst_replace_blind_milestones(self):
        t0 = 1700020000.0
        first = ingest_alert_into_case(
            {
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 5,
                "title": "File added.",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "src_ip": "unknown",
                "victim_ip": "192.168.45.17",
                "file_path": r"C:\Users\victim2\Downloads\same.bin",
                "primary_hash": "b" * 64,
            },
            now_ts=t0,
        )
        c_ep = first["case"]
        c_ep["slm_calls"] = 1
        c_ep["verdict"] = "UNKNOWN"

        # New file_path (with empty process) -> triggers SLM
        new_fp = ingest_alert_into_case(
            {
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 5,
                "title": "File added.",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "src_ip": "unknown",
                "victim_ip": "192.168.45.17",
                "file_path": r"C:\Users\victim2\Downloads\other.bin",
                "primary_hash": "b" * 64,
            },
            now_ts=t0 + 10.0,
        )
        self.assertTrue(new_fp["should_call_slm"])

        # New process_name -> triggers SLM
        new_proc = ingest_alert_into_case(
            {
                "source": "Wazuh SIEM",
                "rule_id": "554",
                "level": 5,
                "title": "Process launched.",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "src_ip": "unknown",
                "victim_ip": "192.168.45.17",
                "file_path": r"C:\Users\victim2\Downloads\other.bin",
                "process_name": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "primary_hash": "b" * 64,
            },
            now_ts=t0 + 20.0,
        )
        self.assertTrue(new_proc["should_call_slm"])

        # Slow trickle of 12 identical alerts spaced >60s apart (no burst) must NOT trigger blind milestone #10
        slow_net = ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 5,
                "title": "Periodic beacon",
                "src_ip": "192.168.63.177",
                "victim_ip": "192.168.214.10",
            },
            now_ts=t0,
        )
        slow_net["case"]["slm_calls"] = 1
        slow_net["case"]["verdict"] = "UNKNOWN"
        for i in range(1, 12):
            step = ingest_alert_into_case(
                {
                    "source": "pfSense / Suricata Syslog",
                    "rule_id": "100200",
                    "level": 5,
                    "title": "Periodic beacon",
                    "src_ip": "192.168.63.177",
                    "victim_ip": "192.168.214.10",
                },
                now_ts=t0 + i * 70.0,
            )
            self.assertFalse(step["should_call_slm"])

        # Fast burst (>=10 alerts within 60s) on UNKNOWN Case MUST trigger once, then respect cooldown
        burst_net = ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 5,
                "title": "Sudden flood",
                "src_ip": "192.168.63.178",
                "victim_ip": "192.168.214.10",
            },
            now_ts=t0,
        )
        burst_net["case"]["slm_calls"] = 1
        burst_net["case"]["verdict"] = "UNKNOWN"
        triggered = []
        for i in range(1, 13):
            b_step = ingest_alert_into_case(
                {
                    "source": "pfSense / Suricata Syslog",
                    "rule_id": "100200",
                    "level": 5,
                    "title": "Sudden flood",
                    "src_ip": "192.168.63.178",
                    "victim_ip": "192.168.214.10",
                },
                now_ts=t0 + i * 2.0,
            )
            if b_step["should_call_slm"]:
                triggered.append(i)
        self.assertEqual(len(triggered), 1)

    def test_followup_endpoint_prompt_adds_neutral_scope_without_verdict_leak(self):
        h1 = "c" * 64
        h2 = "d" * 64
        r1 = ingest_alert_into_case(
            {
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 5,
                "title": "File added.",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "src_ip": "unknown",
                "victim_ip": "192.168.45.17",
                "file_path": r"C:\Users\victim2\Desktop\nc.exe",
                "primary_hash": h1,
            },
            now_ts=time.time() - 30.0,
        )
        finalize_case_analysis(
            r1["case"]["id"],
            verdict="TRUE POSITIVE",
            summary_text="- Phan quyet: TRUE POSITIVE",
            alert_id=r1["alert_id"],
            file_path=r"C:\Users\victim2\Desktop\nc.exe",
            primary_hash=h1,
        )

        captured_prompts = []

        def fake_ollama(messages, tools=None):
            captured_prompts.append(messages[1]["content"])
            return {"message": {"role": "assistant", "content": "- Phan quyet: UNKNOWN\n- Nguyen nhan: Tep moi."}}

        with patch("core.controller.tool_check_file_hash", return_value="[TI Hash] 404 Not Found. Verdict: UNKNOWN"), \
             patch("core.controller.validate_target_agent", return_value=(False, "unit_test")), \
             patch("core.controller.call_ollama", side_effect=fake_ollama), \
             patch("core.controller.save_persistent_state"), \
             patch("core.case_manager.save_persistent_state"):
            run_agent_loop(
                {
                    "source": "Wazuh FIM (syscheck)",
                    "rule_id": "554",
                    "level": 5,
                    "title": "File added.",
                    "agent": "victim-windows-10",
                    "agent_id": "003",
                    "src_ip": "unknown",
                    "agent_ip": "192.168.45.17",
                    "victim_ip": "192.168.45.17",
                    "file_path": r"C:\Users\victim2\Downloads\note.bin",
                    "event_type": "added",
                    "primary_hash": h2,
                }
            )

        self.assertEqual(len(captured_prompts), 1)
        prompt_text = captured_prompts[0]
        self.assertIn("Pham vi phan tich doc lap", prompt_text)
        self.assertIn(r"C:\Users\victim2\Downloads\note.bin", prompt_text)
        self.assertIn(r"C:\Users\victim2\Desktop\nc.exe", prompt_text)
        self.assertNotIn("Verdict hiện tại: TRUE POSITIVE", prompt_text)

    def test_extract_ti_summary_deduplicates_identical_findings(self):
        dup = "[TI Hash] Hash chua tung xuat hien tren CIRCL/HybridAnalysis/VT va MISP (404 Not Found). Verdict: UNKNOWN"
        out = extract_ti_summary(
            [
                {"name": "tool_check_file_hash", "content": dup},
                {"name": "tool_check_file_hash", "content": dup},
            ]
        )
        self.assertEqual(out, dup)


if __name__ == "__main__":
    unittest.main()
