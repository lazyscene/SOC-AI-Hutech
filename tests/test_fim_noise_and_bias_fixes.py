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

from core.case_manager import ingest_alert_into_case  # noqa: E402
from core.controller import run_agent_loop  # noqa: E402
from core.models import EMPTY_FILE_HASHES, is_empty_file_hash  # noqa: E402
from core.safety_gate import reset_safety_rate_limits  # noqa: E402
from tools.threat_intel_tools import TI_CACHE, tool_check_file_hash  # noqa: E402
from web.state import STATE, get_agent_memory_context  # noqa: E402


EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
EMPTY_SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
EMPTY_MD5 = "d41d8cd98f00b204e9800998ecf8427e"
EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"


class TestFimNoiseAndBiasFixes(unittest.TestCase):
    def setUp(self):
        reset_safety_rate_limits()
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


if __name__ == "__main__":
    unittest.main()
