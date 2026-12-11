import os
import sys
import unittest
from unittest.mock import patch

os.environ["SOC_DISABLE_STATE_PERSISTENCE"] = "1"
AGENT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "agent"))
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

from core.controller import _case_has_execution_evidence, run_agent_loop  # noqa: E402
from core.safety_gate import evaluate_llm_action_safety, reset_safety_rate_limits  # noqa: E402
from tools.base import TOOLS_MAP  # noqa: E402
from tools.wazuh_tools import execute_phase1_fast_containment  # noqa: E402
from web.state import STATE  # noqa: E402


class TestFindingContainmentGuards(unittest.TestCase):
    def setUp(self):
        reset_safety_rate_limits()
        STATE["cases"] = []
        STATE["endpoint_containment"] = {}
        STATE["guardrail_events"] = []

    def test_monotonic_isolated_locked_survives_phase1_safety_gate_and_phase2(self):
        STATE["endpoint_containment"]["003"] = {
            "agent_id": "003",
            "victim_ip": "192.168.45.17",
            "phase": "PHASE_2_LOCKED",
            "isolation_status": "ISOLATED (LOCKED)",
            "quarantined_files": [r"c:\users\victim2\downloads\first.exe"],
        }
        with patch("tools.wazuh_tools.validate_target_agent", return_value=(True, "003")), \
             patch("tools.wazuh_tools.validate_quarantine_path", return_value=(True, r"c:\users\victim2\downloads\second.exe")), \
             patch("tools.wazuh_tools.dispatch_wazuh_ar", return_value=(True, "OK")) as mock_ar, \
             patch("tools.wazuh_tools.save_persistent_state"):
            res = execute_phase1_fast_containment(
                agent_id="003",
                victim_ip="192.168.45.17",
                file_path=r"c:\users\victim2\downloads\second.exe",
                case_id="CASE-0001",
            )
        self.assertTrue(res["was_already_locked"])
        self.assertEqual(STATE["endpoint_containment"]["003"]["isolation_status"], "ISOLATED (LOCKED)")
        self.assertIn(r"c:\users\victim2\downloads\second.exe", STATE["endpoint_containment"]["003"]["quarantined_files"])
        self.assertFalse(any(c.args[1] == "!isolate-endpoint" for c in mock_ar.call_args_list))

        allowed, _ = evaluate_llm_action_safety(
            "tool_wazuh_endpoint_response",
            {"agent_id": "003", "action": "release_isolation", "file_path": r"c:\users\victim2\downloads\second.exe"},
            {"case_id": "CASE-0001", "phase1_executed": True},
        )
        self.assertFalse(allowed)
        self.assertEqual(STATE["guardrail_events"][0]["rule_code"], "GRD_MONOTONIC_ISOLATION_LOCK")

        with patch("core.controller.tool_check_file_hash", return_value="[TI Hash] CIRCL KnownMalicious. Verdict: MALICIOUS"), \
             patch("core.controller.validate_target_agent", return_value=(True, "003")), \
             patch("tools.wazuh_tools.dispatch_wazuh_ar", return_value=(True, "OK")), \
             patch("core.controller.tool_wazuh_endpoint_response") as mock_ep, \
             patch.dict(TOOLS_MAP, {"tool_wazuh_endpoint_response": mock_ep}), \
             patch("core.controller.call_ollama", return_value={"message": {"role": "assistant", "content": '{"verdict": "TRUE POSITIVE", "mitre": ["T1204"], "threat_intelligence": "MALICIOUS", "reasoning": "Locked check"}'}}), \
             patch("core.controller.save_persistent_state"), \
             patch("core.case_manager.save_persistent_state"):
            run_agent_loop({
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 5,
                "title": "File added.",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "src_ip": "unknown",
                "victim_ip": "192.168.45.17",
                "file_path": r"c:\users\victim2\downloads\third.exe",
                "event_type": "added",
                "primary_hash": "d" * 64,
            })
        self.assertEqual(STATE["endpoint_containment"]["003"]["isolation_status"], "ISOLATED (LOCKED)")
        self.assertFalse(any((c.kwargs.get("action") == "release_isolation") for c in mock_ep.call_args_list))

    def test_scoped_execution_evidence_1a_allows_open_ep_proc_only_for_malicious_target(self):
        case = {
            "findings": [
                {
                    "id": "F-PROC",
                    "finding_key": "EP_PROC:powershell.exe:92057",
                    "status": "OPEN",
                    "process_name": "powershell.exe",
                    "alerts": [{"rule_id": "92057", "process_name": "powershell.exe", "title": "Suspicious PowerShell"}],
                },
                {
                    "id": "F-FILE-1",
                    "finding_key": "EP_FILE:/tmp/drop1",
                    "status": "OPEN",
                    "alerts": [{"rule_id": "554", "file_path": "/tmp/drop1", "title": "File added."}],
                },
                {
                    "id": "F-FILE-2",
                    "finding_key": "EP_FILE:/tmp/ls",
                    "status": "OPEN",
                    "alerts": [{"rule_id": "554", "file_path": "/tmp/ls", "title": "File added."}],
                },
            ]
        }
        self.assertFalse(_case_has_execution_evidence(case, case["findings"][2], allow_sibling_ep_proc=False))
        self.assertTrue(_case_has_execution_evidence(case, case["findings"][1], allow_sibling_ep_proc=True))
        # Sibling EP_FILE never cross-taints another EP_FILE even when allow_sibling_ep_proc=True
        case_file_only = {
            "findings": [
                {"id": "F-A", "finding_key": "EP_FILE:/tmp/a", "status": "OPEN", "alerts": [{"full_log": "execve"}]},
                case["findings"][2],
            ]
        }
        self.assertFalse(_case_has_execution_evidence(case_file_only, case_file_only["findings"][1], allow_sibling_ep_proc=True))

        # Closed sibling EP_PROC never grants execution evidence even when allow_sibling_ep_proc=True
        case_closed_proc = {
            "findings": [
                {
                    "id": "F-PROC-CLOSED",
                    "finding_key": "EP_PROC:powershell.exe:92057",
                    "status": "CLOSED",
                    "process_name": "powershell.exe",
                    "alerts": [{"rule_id": "92057", "process_name": "powershell.exe", "title": "Suspicious PowerShell"}],
                },
                case["findings"][1],
            ]
        }
        self.assertFalse(_case_has_execution_evidence(case_closed_proc, case_closed_proc["findings"][1], allow_sibling_ep_proc=True))

    def test_llm_safety_ctx_respects_sibling_ep_proc_only_for_malicious_ti(self):
        # Seed case on agent 003 with an OPEN EP_PROC finding
        with patch("core.controller.tool_check_file_hash", return_value="[TI Hash] UNKNOWN"), \
             patch("core.controller.validate_target_agent", return_value=(True, "003")), \
             patch("tools.wazuh_tools.dispatch_wazuh_ar", return_value=(True, "OK")), \
             patch("core.controller.call_ollama", return_value={"message": {"role": "assistant", "content": '{"verdict": "TRUE POSITIVE", "mitre": ["T1059"], "threat_intelligence": "UNKNOWN", "reasoning": "PowerShell execution"}'}}), \
             patch("core.controller.save_persistent_state"), \
             patch("core.case_manager.save_persistent_state"):
            run_agent_loop({
                "source": "Wazuh Sysmon",
                "rule_id": "92057",
                "level": 12,
                "title": "Suspicious PowerShell execution",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "src_ip": "unknown",
                "victim_ip": "192.168.45.17",
                "process_name": "powershell.exe",
            })

        # Reset containment so we can verify benign/unknown drop cannot keep_isolated via sibling EP_PROC
        STATE["endpoint_containment"] = {}
        STATE["guardrail_events"] = []

        llm_calls_unknown = iter([
            {
                "message": {
                    "role": "assistant",
                    "tool_calls": [{
                        "function": {
                            "name": "tool_wazuh_endpoint_response",
                            "arguments": {"agent_id": "003", "action": "keep_isolated", "file_path": "/tmp/unknown_drop.bin", "reason": "Try lock"},
                        }
                    }],
                }
            },
            {
                "message": {
                    "role": "assistant",
                    "content": '{"verdict": "UNKNOWN", "mitre": [], "threat_intelligence": "UNKNOWN", "reasoning": "Unknown static file"}',
                }
            },
        ])
        with patch("core.controller.tool_check_file_hash", return_value="[TI Hash] Not found. Verdict: UNKNOWN"), \
             patch("core.controller.validate_target_agent", return_value=(True, "003")), \
             patch("tools.wazuh_tools.dispatch_wazuh_ar", return_value=(True, "OK")), \
             patch("core.controller.call_ollama", side_effect=lambda *a, **kw: next(llm_calls_unknown)), \
             patch("core.controller.save_persistent_state"), \
             patch("core.case_manager.save_persistent_state"):
            run_agent_loop({
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 10,
                "title": "File added.",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "src_ip": "unknown",
                "victim_ip": "192.168.45.17",
                "file_path": "/tmp/unknown_drop.bin",
                "event_type": "added",
                "primary_hash": "a" * 64,
            })
        self.assertTrue(any(ev.get("rule_code") == "GRD_STATIC_FIM_NO_EXECUTION" for ev in STATE["guardrail_events"]))
        self.assertNotEqual((STATE["endpoint_containment"].get("003") or {}).get("isolation_status"), "ISOLATED (LOCKED)")

        # Malicious TI drop WITH OPEN sibling EP_PROC CAN keep_isolated
        STATE["endpoint_containment"] = {}
        STATE["guardrail_events"] = []
        llm_calls_mal = iter([
            {
                "message": {
                    "role": "assistant",
                    "tool_calls": [{
                        "function": {
                            "name": "tool_wazuh_endpoint_response",
                            "arguments": {"agent_id": "003", "action": "keep_isolated", "file_path": "/tmp/evil_drop.exe", "reason": "Malicious drop with active EP_PROC"},
                        }
                    }],
                }
            },
            {
                "message": {
                    "role": "assistant",
                    "content": '{"verdict": "TRUE POSITIVE", "mitre": ["T1204"], "threat_intelligence": "MALICIOUS", "reasoning": "Malicious drop locked"}',
                }
            },
        ])
        with patch("core.controller.tool_check_file_hash", return_value="[TI Hash] CIRCL KnownMalicious. Verdict: MALICIOUS"), \
             patch("core.controller.validate_target_agent", return_value=(True, "003")), \
             patch("tools.wazuh_tools.dispatch_wazuh_ar", return_value=(True, "OK")), \
             patch("core.controller.call_ollama", side_effect=lambda *a, **kw: next(llm_calls_mal)), \
             patch("core.controller.save_persistent_state"), \
             patch("core.case_manager.save_persistent_state"):
            run_agent_loop({
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 5,
                "title": "File added.",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "src_ip": "unknown",
                "victim_ip": "192.168.45.17",
                "file_path": "/tmp/evil_drop.exe",
                "event_type": "added",
                "primary_hash": "b" * 64,
            })
        self.assertFalse(any(ev.get("rule_code") == "GRD_STATIC_FIM_NO_EXECUTION" for ev in STATE["guardrail_events"]))
        self.assertEqual(STATE["endpoint_containment"]["003"]["isolation_status"], "ISOLATED (LOCKED)")

    def test_whitespace_agent_id_preserves_isolated_locked_in_phase2(self):
        STATE["endpoint_containment"]["003"] = {
            "agent_id": "003",
            "victim_ip": "192.168.45.17",
            "phase": "PHASE_2_LOCKED",
            "isolation_status": "ISOLATED (LOCKED)",
            "quarantined_files": [r"c:\users\victim2\downloads\first.exe"],
        }
        with patch("core.controller.tool_check_file_hash", return_value="[TI Hash] CIRCL KnownMalicious. Verdict: MALICIOUS"), \
             patch("tools.wazuh_tools.dispatch_wazuh_ar", return_value=(True, "OK")), \
             patch("core.controller.tool_wazuh_endpoint_response") as mock_ep, \
             patch.dict(TOOLS_MAP, {"tool_wazuh_endpoint_response": mock_ep}), \
             patch("core.controller.call_ollama", return_value={"message": {"role": "assistant", "content": '{"verdict": "TRUE POSITIVE", "mitre": ["T1204"], "threat_intelligence": "MALICIOUS", "reasoning": "Locked check"}'}}), \
             patch("core.controller.save_persistent_state"), \
             patch("core.case_manager.save_persistent_state"):
            run_agent_loop({
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 5,
                "title": "File added.",
                "agent": "victim-windows-10",
                "agent_id": " 003 ",
                "src_ip": "unknown",
                "victim_ip": "192.168.45.17",
                "file_path": r"c:\users\victim2\downloads\fourth.exe",
                "event_type": "added",
                "primary_hash": "e" * 64,
            })
        self.assertEqual(STATE["endpoint_containment"]["003"]["isolation_status"], "ISOLATED (LOCKED)")
        self.assertNotIn(" 003 ", STATE["endpoint_containment"])
        self.assertFalse(any(c.kwargs.get("action") == "release_isolation" for c in mock_ep.call_args_list))
        self.assertIn("Giữ khóa cô lập mạng", STATE["decisions"][0]["endpoint_response"])

    def test_target_finding_none_with_non_empty_findings_does_not_fallback_to_case_wide_evidence(self):
        case_with_only_file_and_closed_proc = {
            "seen_processes": ["powershell.exe"],
            "incident_alerts": [
                {"rule_id": "92057", "process_name": "powershell.exe", "title": "Suspicious PowerShell"}
            ],
            "findings": [
                {
                    "id": "F-FILE",
                    "finding_key": "EP_FILE:/tmp/a",
                    "status": "OPEN",
                    "alerts": [{"full_log": "execve"}],
                },
                {
                    "id": "F-PROC-CLOSED",
                    "finding_key": "EP_PROC:powershell.exe:92057",
                    "status": "CLOSED",
                    "process_name": "powershell.exe",
                    "alerts": [{"rule_id": "92057", "process_name": "powershell.exe"}],
                },
            ],
        }
        self.assertFalse(
            _case_has_execution_evidence(case_with_only_file_and_closed_proc, None, allow_sibling_ep_proc=False)
        )
        self.assertFalse(
            _case_has_execution_evidence(case_with_only_file_and_closed_proc, None, allow_sibling_ep_proc=True)
        )

        case_with_open_proc = {
            "seen_processes": ["powershell.exe"],
            "incident_alerts": [
                {"rule_id": "92057", "process_name": "powershell.exe", "title": "Suspicious PowerShell"}
            ],
            "findings": [
                {
                    "id": "F-PROC-OPEN",
                    "finding_key": "EP_PROC:powershell.exe:92057",
                    "status": "OPEN",
                    "process_name": "powershell.exe",
                    "alerts": [{"rule_id": "92057", "process_name": "powershell.exe"}],
                },
            ],
        }
        self.assertFalse(_case_has_execution_evidence(case_with_open_proc, None, allow_sibling_ep_proc=False))
        self.assertTrue(_case_has_execution_evidence(case_with_open_proc, None, allow_sibling_ep_proc=True))

        # Legacy Case without Findings still falls back to seen_processes / incident_alerts
        legacy_case = {
            "findings": [],
            "seen_processes": ["powershell.exe"],
            "incident_alerts": [],
        }
        self.assertTrue(_case_has_execution_evidence(legacy_case, None, allow_sibling_ep_proc=False))
