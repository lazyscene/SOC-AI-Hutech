"""Regression tests for CASE-0087 tailer reliability, per-case locking, audit replay, and static FIM guardrails."""

import json
import os
import sys
import tempfile
import threading
import types
import unittest
from collections import deque
from unittest.mock import patch

os.environ["SOC_DISABLE_STATE_PERSISTENCE"] = "1"

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
AGENT_DIR = os.path.join(REPO_ROOT, "agent")
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

from core.case_manager import finalize_case_analysis, ingest_alert_into_case  # noqa: E402
from core.contingency_room import ensure_default_rooms  # noqa: E402
from core.controller import replay_case_alerts, run_agent_loop  # noqa: E402
from core.safety_gate import reset_safety_rate_limits  # noqa: E402
from tools.base import TOOLS_MAP  # noqa: E402
from tools.threat_intel_tools import TI_CACHE  # noqa: E402
from watchers import tailers  # noqa: E402
from web.state import STATE, load_persistent_state, save_persistent_state  # noqa: E402


def _import_route(name: str):
    try:
        import web.routes as routes_mod
        return getattr(routes_mod, name)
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
            import web.routes as routes_mod
            return getattr(routes_mod, name)


def _import_replay_route():
    return _import_route("replay_case")


class TestTailerReliability(unittest.TestCase):
    def setUp(self):
        reset_safety_rate_limits()
        tailers.last_alert_time.clear()
        STATE["reasoning_stream"].clear()

    def test_consume_new_alert_lines_rewinds_partial_line_until_newline_and_logs_corrupted_json(self):
        line1_obj = {
            "id": "1796876293.582884",
            "rule": {"id": "554", "level": 5, "description": "File added to the system.", "groups": ["ossec", "syscheck"]},
            "agent": {"id": "003", "name": "victim-windows-10", "ip": "192.168.45.17"},
            "syscheck": {
                "path": r"c:\users\victim2\desktop\wannacry.bin",
                "event": "added",
                "sha256_after": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            },
        }
        line2_obj = {
            "id": "1796876293.584136",
            "rule": {"id": "550", "level": 7, "description": "Integrity checksum changed.", "groups": ["ossec", "syscheck"]},
            "agent": {"id": "003", "name": "victim-windows-10", "ip": "192.168.45.17"},
            "syscheck": {
                "path": r"c:\users\victim2\desktop\wannacry.bin",
                "event": "modified",
                "sha256_after": "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa",
            },
        }
        line3_obj = {
            "id": "1796876294.000001",
            "rule": {"id": "554", "level": 5, "description": "Valid alert after corrupt line.", "groups": ["ossec", "syscheck"]},
            "agent": {"id": "003", "name": "victim-windows-10", "ip": "192.168.45.17"},
            "syscheck": {
                "path": r"c:\users\victim2\desktop\after.bin",
                "event": "added",
                "sha256_after": "a" * 64,
            },
        }

        line1_bytes = (json.dumps(line1_obj) + "\n").encode("utf-8")
        line2_bytes = (json.dumps(line2_obj) + "\n").encode("utf-8")
        half = len(line2_bytes) // 2
        line2_part1, line2_part2 = line2_bytes[:half], line2_bytes[half:]
        line3_bytes = (json.dumps(line3_obj) + "\n").encode("utf-8")

        captured = []
        seen_ids = deque(maxlen=100)

        def fake_on_event(data, is_historical=False, seen_ids=None):
            captured.append((data.get("id"), data["rule"]["id"], data["syscheck"]["sha256_after"]))

        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp_path = tmp.name
        try:
            with open(tmp_path, "wb") as w:
                w.write(line1_bytes + line2_part1)
                w.flush()

            with open(tmp_path, "rb") as r:
                processed1, has_partial1 = tailers.consume_new_alert_lines(r, seen_ids, on_event=fake_on_event)
                self.assertEqual(processed1, 1)
                self.assertTrue(has_partial1)
                self.assertEqual(r.tell(), len(line1_bytes))
                self.assertEqual(len(captured), 1)
                self.assertEqual(captured[0][1], "554")

                # Finish writing line2 + newline, plus corrupted line + valid line3
                with open(tmp_path, "ab") as w:
                    w.write(line2_part2)
                    w.write(b"{corrupted json\n")
                    w.write(line3_bytes)
                    w.flush()

                processed2, has_partial2 = tailers.consume_new_alert_lines(r, seen_ids, on_event=fake_on_event)
                self.assertFalse(has_partial2)
                self.assertEqual(processed2, 2)
                self.assertEqual([c[1] for c in captured], ["554", "550", "554"])
                self.assertEqual(
                    captured[1][2],
                    "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa",
                )
                self.assertTrue(
                    any(
                        item.get("type") == "WARNING" and "JSON" in item.get("message", "")
                        for item in STATE["reasoning_stream"]
                    ),
                    "Malformed complete JSON line must emit WARNING instead of silent drop",
                )
        finally:
            os.remove(tmp_path)


class TestReplayConcurrencyAndAuditMode(unittest.TestCase):
    def setUp(self):
        reset_safety_rate_limits()
        tailers.last_alert_time.clear()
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
        STATE["decisions"].clear()
        STATE["reasoning_stream"].clear()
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

    def test_replay_route_rejects_while_analyzing_and_per_case_lock_serializes_execution(self):
        replay_case_route = _import_replay_route()
        empty_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        wc_sha = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"

        r1 = ingest_alert_into_case(
            {
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 5,
                "title": "File added to the system.",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "src_ip": "unknown",
                "victim_ip": "192.168.45.17",
                "file_path": r"c:\users\victim2\desktop\wannacry.bin",
                "event_type": "added",
                "primary_hash": empty_sha,
            }
        )
        case_obj = r1["case"]
        case_id = case_obj["id"]
        finalize_case_analysis(
            case_id,
            verdict="UNKNOWN",
            summary_text="- Phan quyet: UNKNOWN",
            alert_id=r1["alert_id"],
            file_path=r"c:\users\victim2\desktop\wannacry.bin",
            primary_hash=empty_sha,
        )

        entered_live = threading.Event()
        release_live = threading.Event()
        execution_order = []

        def fake_ti(file_hash):
            if file_hash == wc_sha:
                return "[TI Hash] CIRCL KnownMalicious (malshare.com). Verdict: MALICIOUS"
            return "[TI Hash] 404 Not Found. Verdict: UNKNOWN"

        def fake_ollama(messages, tools=None):
            user_text = messages[1]["content"]
            if "Replay kiểm toán" not in user_text:
                execution_order.append("live_enter")
                entered_live.set()
                release_live.wait(timeout=3.0)
                execution_order.append("live_exit")
                return {
                    "message": {
                        "role": "assistant",
                        "content": "- Phan quyet: TRUE POSITIVE\n- Nguyen nhan: Phat hien WannaCry.",
                    }
                }
            execution_order.append("replay_enter")
            if empty_sha in user_text:
                return {"message": {"role": "assistant", "content": "- Phan quyet: UNKNOWN\n- Nguyen nhan: 0 byte."}}
            return {"message": {"role": "assistant", "content": "- Phan quyet: TRUE POSITIVE\n- Nguyen nhan: WannaCry."}}

        live_alert = {
            "source": "Wazuh FIM (syscheck)",
            "rule_id": "554",
            "level": 5,
            "title": "File added to the system.",
            "agent": "victim-windows-10",
            "agent_id": "003",
            "src_ip": "unknown",
            "agent_ip": "192.168.45.17",
            "victim_ip": "192.168.45.17",
            "file_path": r"c:\users\victim2\desktop\wannacry.bin",
            "event_type": "added",
            "primary_hash": wc_sha,
        }

        with patch("core.controller.tool_check_file_hash", side_effect=fake_ti), \
             patch("core.controller.validate_target_agent", return_value=(False, "unit_test")), \
             patch("core.controller.call_ollama", side_effect=fake_ollama), \
             patch("core.controller.save_persistent_state"), \
             patch("core.case_manager.save_persistent_state"):
            t_live = threading.Thread(target=run_agent_loop, args=(live_alert,), daemon=True)
            t_live.start()
            self.assertTrue(entered_live.wait(timeout=2.0), "Live thread did not enter LLM")

            busy_res = replay_case_route(case_id)
            self.assertFalse(busy_res.get("success"), "Replay API must reject while Case is analyzing")
            self.assertTrue(busy_res.get("busy"), "Replay API must return busy=True while Case is analyzing")

            t_replay = threading.Thread(target=replay_case_alerts, args=(case_id,), daemon=True)
            t_replay.start()
            threading.Event().wait(0.08)
            self.assertEqual(
                execution_order,
                ["live_enter"],
                "Replay thread must block on per-case lock until live analysis completes",
            )

            release_live.set()
            t_live.join(timeout=3.0)
            t_replay.join(timeout=3.0)

        self.assertEqual(execution_order, ["live_enter", "live_exit", "replay_enter"])
        self.assertEqual(case_obj["verdict"], "TRUE POSITIVE")
        self.assertIn("WannaCry", case_obj["summary"])
        self.assertFalse(case_obj["is_analyzing"])

    def test_manual_replay_is_read_only_audit_while_followup_catchup_executes_actions(self):
        wc_sha = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"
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
                "file_path": r"c:\users\victim2\desktop\wannacry.bin",
                "event_type": "added",
                "primary_hash": wc_sha,
            }
        )
        case_id = r1["case"]["id"]
        finalize_case_analysis(
            case_id,
            verdict="TRUE POSITIVE",
            summary_text="- Phan quyet: TRUE POSITIVE",
            alert_id=r1["alert_id"],
            file_path=r"c:\users\victim2\desktop\wannacry.bin",
            primary_hash=wc_sha,
        )

        call_num = {"n": 0}

        def llm_with_tool_call(messages, tools=None):
            call_num["n"] += 1
            if tools and call_num["n"] % 2 == 1:
                return {
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "function": {
                                    "name": "tool_wazuh_endpoint_response",
                                    "arguments": {
                                        "agent_id": "003",
                                        "action": "fast_contain",
                                        "file_path": r"c:\users\victim2\desktop\wannacry.bin",
                                        "reason": "Test replay audit skip",
                                    },
                                }
                            }
                        ],
                    }
                }
            return {
                "message": {
                    "role": "assistant",
                    "content": "- Phan quyet: TRUE POSITIVE\n- Nguyen nhan: WannaCry xac minh qua TI.",
                }
            }

        with patch(
            "core.controller.tool_check_file_hash",
            return_value="[TI Hash] CIRCL KnownMalicious (malshare.com). Verdict: MALICIOUS",
        ), patch("core.controller.validate_target_agent", return_value=(True, "003")), patch(
            "core.controller.execute_phase1_fast_containment"
        ) as mock_phase1, patch(
            "core.controller.tool_wazuh_endpoint_response"
        ) as mock_ep_resp, patch(
            "core.controller.tool_block_firewall_ip"
        ) as mock_fw_block, patch.dict(
            TOOLS_MAP,
            {
                "tool_wazuh_endpoint_response": mock_ep_resp,
                "tool_block_firewall_ip": mock_fw_block,
            },
        ), patch(
            "core.controller.call_ollama", side_effect=llm_with_tool_call
        ), patch(
            "core.controller.save_persistent_state"
        ), patch(
            "core.case_manager.save_persistent_state"
        ):
            replayed = replay_case_alerts(case_id)
            self.assertEqual(replayed, 1)
            mock_phase1.assert_not_called()
            mock_ep_resp.assert_not_called()
            mock_fw_block.assert_not_called()
            self.assertEqual(STATE["stats"]["guardrail_blocks"], 0)

            # Follow-up automated catchup (_followup_slm=True) MUST still execute Phase 1 containment
            followup_payload = dict(r1["case"]["incident_alerts"][0])
            followup_payload["_replay_case_id"] = case_id
            followup_payload["_followup_slm"] = True
            followup_payload["_followup_reason"] = "Catchup"
            mock_phase1.return_value = {
                "executed": True,
                "quarantined_file": r"c:\users\victim2\desktop\wannacry.bin",
                "killed_process": None,
            }
            run_agent_loop(followup_payload)
            mock_phase1.assert_called_once()


class TestStaticFimAndEmptyFileGuardrails(unittest.TestCase):
    def setUp(self):
        reset_safety_rate_limits()
        tailers.last_alert_time.clear()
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
        STATE["decisions"].clear()
        STATE["reasoning_stream"].clear()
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

    def test_empty_file_blocks_keep_isolated_even_when_agent_already_isolated(self):
        STATE["endpoint_containment"]["003"] = {
            "agent_id": "003",
            "victim_ip": "192.168.45.17",
            "isolation_status": "ISOLATED (LOCKED)",
        }
        empty_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

        step = {"n": 0}

        def llm_calls_keep_isolated(messages, tools=None):
            step["n"] += 1
            if step["n"] == 1:
                return {
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "function": {
                                    "name": "tool_wazuh_endpoint_response",
                                    "arguments": {
                                        "agent_id": "003",
                                        "action": "keep_isolated",
                                        "file_path": r"c:\users\victim2\desktop\wannacry.bin",
                                        "reason": "Maintain isolation",
                                    },
                                }
                            }
                        ],
                    }
                }
            return {"message": {"role": "assistant", "content": "- Phan quyet: UNKNOWN\n- Nguyen nhan: Empty file."}}

        with patch("core.controller.validate_target_agent", return_value=(True, "003")), \
             patch("core.controller.tool_wazuh_endpoint_response") as mock_ep_resp, \
             patch.dict(TOOLS_MAP, {"tool_wazuh_endpoint_response": mock_ep_resp}), \
             patch("core.controller.call_ollama", side_effect=llm_calls_keep_isolated), \
             patch("core.controller.save_persistent_state"), \
             patch("core.case_manager.save_persistent_state"):
            run_agent_loop(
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
                    "file_path": r"c:\users\victim2\desktop\wannacry.bin",
                    "event_type": "added",
                    "primary_hash": empty_sha,
                }
            )

        mock_ep_resp.assert_not_called()
        codes = [ev.get("rule_code") for ev in STATE["guardrail_events"]]
        self.assertIn("GRD_EMPTY_FILE_ACTION", codes)

    def test_pure_static_fim_wannacry_blocks_llm_keep_isolated_and_triggers_release_isolation(self):
        wc_sha = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"
        step = {"n": 0}

        def llm_tries_keep_isolated(messages, tools=None):
            step["n"] += 1
            if step["n"] == 1:
                return {
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "function": {
                                    "name": "tool_wazuh_endpoint_response",
                                    "arguments": {
                                        "agent_id": "003",
                                        "action": "keep_isolated",
                                        "file_path": r"c:\users\victim2\downloads\wannacry.bin",
                                        "reason": "WannaCry filename lateral movement risk",
                                    },
                                }
                            }
                        ],
                    }
                }
            return {
                "message": {
                    "role": "assistant",
                    "content": "- Phan quyet: TRUE POSITIVE\n- MITRE ATT&CK: T1570\n- Nguyen nhan: Static WannaCry dropped.",
                }
            }

        def fake_phase1_static(**kwargs):
            STATE["endpoint_containment"]["003"] = {
                "agent_id": "003",
                "victim_ip": "192.168.45.17",
                "isolation_status": "TEMP_ISOLATED",
                "file_quarantined": True,
                "quarantined_file": kwargs.get("file_path"),
                "quarantined_files": [kwargs.get("file_path")],
                "source_case_id": kwargs.get("case_id", ""),
                "case_ids": [kwargs.get("case_id")] if kwargs.get("case_id") else [],
            }
            return {
                "executed": True,
                "quarantined_file": kwargs.get("file_path"),
                "killed_process": None,
            }

        with patch(
            "core.controller.tool_check_file_hash",
            return_value="[TI Hash] CIRCL KnownMalicious (malshare.com). Verdict: MALICIOUS",
        ), patch("core.controller.validate_target_agent", return_value=(True, "003")), patch(
            "core.controller.execute_phase1_fast_containment",
            side_effect=fake_phase1_static,
        ), patch("core.controller.tool_wazuh_endpoint_response") as mock_ep_resp, patch.dict(
            TOOLS_MAP, {"tool_wazuh_endpoint_response": mock_ep_resp}
        ), patch(
            "core.controller.call_ollama", side_effect=llm_tries_keep_isolated
        ), patch(
            "core.controller.save_persistent_state"
        ), patch(
            "core.case_manager.save_persistent_state"
        ):
            run_agent_loop(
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
                    "file_path": r"c:\users\victim2\downloads\wannacry.bin",
                    "event_type": "added",
                    "primary_hash": wc_sha,
                }
            )

        codes = [ev.get("rule_code") for ev in STATE["guardrail_events"]]
        self.assertIn("GRD_STATIC_FIM_NO_EXECUTION", codes)
        mock_ep_resp.assert_not_called()
        self.assertEqual(STATE["endpoint_containment"]["003"]["isolation_status"], "TEMP_ISOLATED")
        iso_dec = next(
            d for d in STATE["tactical_decisions"]
            if d.get("control_key") == "ENDPOINT_ISOLATION:003" and d.get("status") == "ACTIVE"
        )
        self.assertIsNotNone(iso_dec.get("pending_revert_proposal"))
        self.assertEqual(iso_dec["pending_revert_proposal"].get("proposed_by"), "AI_SOAR")
        self.assertIn("Chờ xác nhận", STATE["decisions"][0]["endpoint_response"])

    def test_case_with_prior_powershell_execution_still_allows_keep_isolated_on_followup_fim(self):
        nc_sha = "e8fbec25db4f9d95b5e8f41cca51a4b32be8674a4dea7a45b6f7aeb22dbc38db"
        # First alert in Case captures Sysmon PowerShell -EncodedCommand execution
        r1 = ingest_alert_into_case(
            {
                "source": "Wazuh SIEM",
                "rule_id": "92057",
                "level": 12,
                "title": "Suspicious PowerShell Command Line Detected",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "src_ip": "unknown",
                "agent_ip": "192.168.45.17",
                "victim_ip": "192.168.45.17",
                "process_name": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "process_id": "4112",
                "mitre": ["T1059.001 - PowerShell"],
            }
        )
        r1["case"]["slm_calls"] = 1
        STATE["endpoint_containment"]["003"] = {
            "agent_id": "003",
            "victim_ip": "192.168.45.17",
            "isolation_status": "TEMP_ISOLATED",
        }

        step = {"n": 0}

        def llm_calls_keep_isolated(messages, tools=None):
            step["n"] += 1
            if step["n"] == 1:
                return {
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "function": {
                                    "name": "tool_wazuh_endpoint_response",
                                    "arguments": {
                                        "agent_id": "003",
                                        "action": "keep_isolated",
                                        "file_path": r"c:\users\victim2\downloads\nc.exe",
                                        "reason": "PowerShell execution + nc.exe drop",
                                    },
                                }
                            }
                        ],
                    }
                }
            return {
                "message": {
                    "role": "assistant",
                    "content": "- Phan quyet: TRUE POSITIVE\n- MITRE ATT&CK: T1059.001",
                }
            }

        with patch(
            "core.controller.tool_check_file_hash",
            return_value="[TI Hash] CIRCL KnownMalicious (malshare.com). Verdict: MALICIOUS",
        ), patch("core.controller.validate_target_agent", return_value=(True, "003")), patch(
            "core.controller.execute_phase1_fast_containment",
            return_value={
                "executed": True,
                "quarantined_file": r"c:\users\victim2\downloads\nc.exe",
                "killed_process": None,
            },
        ), patch("core.controller.tool_wazuh_endpoint_response") as mock_ep_resp, patch.dict(
            TOOLS_MAP, {"tool_wazuh_endpoint_response": mock_ep_resp}
        ), patch(
            "core.controller.call_ollama", side_effect=llm_calls_keep_isolated
        ), patch(
            "core.controller.save_persistent_state"
        ), patch(
            "core.case_manager.save_persistent_state"
        ):
            run_agent_loop(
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
                    "file_path": r"c:\users\victim2\downloads\nc.exe",
                    "event_type": "added",
                    "primary_hash": nc_sha,
                }
            )

        codes = [ev.get("rule_code") for ev in STATE["guardrail_events"]]
        self.assertNotIn("GRD_STATIC_FIM_NO_EXECUTION", codes)
        mock_ep_resp.assert_called_once()
        self.assertEqual(mock_ep_resp.call_args[1].get("action") or mock_ep_resp.call_args.kwargs.get("action"), "keep_isolated")

    def test_cases_js_renders_busy_indicator_and_disables_replay_while_analyzing(self):
        cases_js_path = os.path.join(REPO_ROOT, "agent", "web", "static", "js", "modules", "cases.js")
        with open(cases_js_path, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn("isAnalyzing: Boolean(c.is_analyzing)", content)
        self.assertIn("AI đang phân tích...", content)
        self.assertIn("Đang phân tích...", content)
        self.assertIn("disabled title=\"AI đang phân tích Case này...\"", content)


class TestRoomDeletionAndRedropPersistence(unittest.TestCase):
    def setUp(self):
        reset_safety_rate_limits()
        tailers.last_alert_time.clear()
        TI_CACHE.clear()
        STATE["cases"] = []
        STATE["parent_incidents"] = []
        STATE["assets"] = []
        STATE["contingency_rooms"] = []
        STATE.pop("_rooms_initialized", None)
        STATE["tactical_decisions"] = []
        STATE["endpoint_containment"] = {}
        STATE["agent_ip_registry"] = {}
        STATE["control_audit_logs"] = []
        STATE["guardrail_events"] = []
        STATE["decisions"].clear()
        STATE["reasoning_stream"].clear()

    def test_delete_all_rooms_persists_across_reload_and_returns_decisions(self):
        remove_room_route = _import_route("remove_contingency_room")
        rooms = ensure_default_rooms()
        self.assertEqual([r["id"] for r in rooms], ["ROOM-0001"])

        with patch("core.contingency_room.save_persistent_state"):
            res = remove_room_route("ROOM-0001")
        self.assertTrue(res.get("success"))
        self.assertEqual(res.get("rooms"), [])
        self.assertIn("decisions", res)

        with tempfile.TemporaryDirectory() as tmpdir:
            temp_state_file = os.path.join(tmpdir, "soc_state.json")
            with patch.dict(os.environ, {"SOC_DISABLE_STATE_PERSISTENCE": "0"}):
                self.assertTrue(save_persistent_state(state_file=temp_state_file))
                STATE["contingency_rooms"] = []
                STATE.pop("_rooms_initialized", None)
                self.assertTrue(load_persistent_state(state_file=temp_state_file))
                reloaded_rooms = ensure_default_rooms()
                self.assertEqual(
                    reloaded_rooms,
                    [],
                    "Deleting all Contingency Rooms must stay empty after reload instead of resurrecting ROOM-0001",
                )

    def test_rooms_js_exposes_delete_button_on_directory_cards_and_updates_decisions(self):
        rooms_js_path = os.path.join(REPO_ROOT, "agent", "web", "static", "js", "modules", "rooms.js")
        with open(rooms_js_path, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn("async function deleteCurrentRoom(explicitRoomId = '', explicitRoomName = '')", content)
        self.assertIn("cachedTacticalDecisions = data.decisions", content)
        self.assertIn("deleteCurrentRoom('${escapeHtml(r.id)}'", content)

    def test_tailer_deletion_evicts_fim_cooldown_so_immediate_redrop_fires(self):
        wc_sha = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"
        added_1 = {
            "id": "fim-add-1",
            "rule": {"id": "554", "level": 5, "description": "File added to the system.", "groups": ["ossec", "syscheck"]},
            "agent": {"id": "003", "name": "victim-windows-10", "ip": "192.168.45.17"},
            "syscheck": {"path": r"c:\users\victim2\desktop\wannacry.bin", "event": "added", "sha256_after": wc_sha},
        }
        deleted_quarantine = {
            "id": "fim-del-1",
            "rule": {"id": "553", "level": 7, "description": "File deleted.", "groups": ["ossec", "syscheck"]},
            "agent": {"id": "003", "name": "victim-windows-10", "ip": "192.168.45.17"},
            "syscheck": {"path": r"c:\users\victim2\desktop\wannacry.bin", "event": "deleted", "sha256_after": wc_sha},
        }
        added_2 = {
            "id": "fim-add-2",
            "rule": {"id": "554", "level": 5, "description": "File added to the system.", "groups": ["ossec", "syscheck"]},
            "agent": {"id": "003", "name": "victim-windows-10", "ip": "192.168.45.17"},
            "syscheck": {"path": r"c:\users\victim2\desktop\wannacry.bin", "event": "added", "sha256_after": wc_sha},
        }

        with patch("watchers.tailers.threading.Thread") as mock_thread, \
             patch("watchers.tailers.time.time", side_effect=[1000.0, 1002.0, 1005.0]):
            ev1 = tailers.process_alert_event(added_1)
            ev_del = tailers.process_alert_event(deleted_quarantine)
            ev2 = tailers.process_alert_event(added_2)

        self.assertIsNotNone(ev1)
        self.assertIsNone(ev_del)
        self.assertIsNotNone(ev2, "Re-drop after deletion/quarantine must bypass 60s FIM cooldown")
        self.assertEqual(mock_thread.call_count, 2)

    def test_ingest_flags_malicious_redrop_and_triggers_slm(self):
        wc_sha = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"
        alert = {
            "source": "Wazuh FIM (syscheck)",
            "rule_id": "554",
            "level": 5,
            "title": "File added to the system.",
            "agent": "victim-windows-10",
            "agent_id": "003",
            "src_ip": "unknown",
            "agent_ip": "192.168.45.17",
            "victim_ip": "192.168.45.17",
            "file_path": r"c:\users\victim2\desktop\wannacry.bin",
            "event_type": "added",
            "primary_hash": wc_sha,
        }
        r1 = ingest_alert_into_case(alert, now_ts=1700100000.0)
        self.assertFalse(r1.get("is_malicious_redrop"))
        finalize_case_analysis(
            r1["case"]["id"],
            verdict="TRUE POSITIVE",
            summary_text="- Phan quyet: TRUE POSITIVE",
            alert_id=r1["alert_id"],
            file_path=r"c:\users\victim2\desktop\wannacry.bin",
            primary_hash=wc_sha,
        )
        STATE["endpoint_containment"]["003"] = {
            "agent_id": "003",
            "quarantined_files": [r"c:\users\victim2\desktop\wannacry.bin"],
            "isolation_status": "NORMAL",
        }

        r2 = ingest_alert_into_case(alert, now_ts=1700100120.0)
        self.assertTrue(r2["should_call_slm"])
        self.assertTrue(r2.get("is_malicious_redrop"))
        self.assertIn("Tái xuất hiện", r2["reason"])
        self.assertEqual(r2["case"].get("redrop_count"), 1)
        self.assertTrue(r2["case"]["incident_alerts"][-1].get("is_malicious_redrop"))

    def test_redrop_runs_phase1_injects_persistence_prompt_and_escalates_keep_isolated(self):
        wc_sha = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"
        alert = {
            "source": "Wazuh FIM (syscheck)",
            "rule_id": "554",
            "level": 5,
            "title": "File added to the system.",
            "agent": "victim-windows-10",
            "agent_id": "003",
            "src_ip": "unknown",
            "agent_ip": "192.168.45.17",
            "victim_ip": "192.168.45.17",
            "file_path": r"c:\users\victim2\desktop\wannacry.bin",
            "event_type": "added",
            "primary_hash": wc_sha,
        }

        captured_prompts = []
        ep_actions = []

        def fake_phase1(**kwargs):
            STATE["endpoint_containment"]["003"] = {
                "agent_id": "003",
                "victim_ip": "192.168.45.17",
                "isolation_status": "TEMP_ISOLATED",
                "quarantined_file": kwargs.get("file_path"),
                "quarantined_files": [kwargs.get("file_path")],
            }
            return {
                "executed": True,
                "quarantined_file": kwargs.get("file_path"),
                "killed_process": None,
            }

        def fake_ep_resp(**kwargs):
            ep_actions.append(kwargs.get("action"))
            if kwargs.get("action") == "release_isolation":
                STATE["endpoint_containment"]["003"]["isolation_status"] = "NORMAL"
            elif kwargs.get("action") == "keep_isolated":
                STATE["endpoint_containment"]["003"]["isolation_status"] = "ISOLATED (LOCKED)"
            return "OK"

        def fake_llm(messages, tools=None):
            captured_prompts.append(messages[1]["content"])
            return {
                "message": {
                    "role": "assistant",
                    "content": "- Phan quyet: TRUE POSITIVE\n- MITRE ATT&CK: T1547\n- Nguyen nhan: WannaCry persistence redrop.",
                }
            }

        with patch(
            "core.controller.tool_check_file_hash",
            return_value="[TI Hash] CIRCL KnownMalicious (malshare.com). Verdict: MALICIOUS",
        ), patch("core.controller.validate_target_agent", return_value=(True, "003")), patch(
            "core.controller.execute_phase1_fast_containment", side_effect=fake_phase1
        ) as mock_phase1, patch(
            "core.controller.tool_wazuh_endpoint_response", side_effect=fake_ep_resp
        ), patch.dict(
            TOOLS_MAP, {"tool_wazuh_endpoint_response": fake_ep_resp}
        ), patch(
            "core.controller.call_ollama", side_effect=fake_llm
        ), patch(
            "core.controller.save_persistent_state"
        ), patch(
            "core.case_manager.save_persistent_state"
        ):
            # Drop #1: Phase 1 quarantines & temp-isolates, Phase 2 deterministic fallback opens Pending Revert Proposal
            run_agent_loop(dict(alert))
            iso_after_drop1 = next(
                d for d in STATE["tactical_decisions"]
                if d.get("control_key") == "ENDPOINT_ISOLATION:003" and d.get("status") == "ACTIVE"
            )
            self.assertIsNotNone(iso_after_drop1.get("pending_revert_proposal"))
            self.assertEqual(ep_actions, [])

            # Drop #2 (same file re-dropped): MUST run Phase 1 again + inject Persistence context + escalate keep_isolated + clear stale proposal
            run_agent_loop(dict(alert))

        self.assertEqual(mock_phase1.call_count, 2)
        self.assertEqual(len(captured_prompts), 2)
        self.assertIn("Tái xuất hiện", captured_prompts[1])
        self.assertIn("Persistence", captured_prompts[1])
        self.assertEqual(ep_actions, ["keep_isolated"])
        self.assertEqual(STATE["endpoint_containment"]["003"]["isolation_status"], "ISOLATED (LOCKED)")
        self.assertIsNone(iso_after_drop1.get("pending_revert_proposal"))
        codes = [ev.get("rule_code") for ev in STATE["guardrail_events"]]
        self.assertNotIn("GRD_STATIC_FIM_NO_EXECUTION", codes)

    def test_llm_phase2_release_isolation_opens_revert_proposal_without_auto_unisolate(self):
        wc_sha = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"
        step = {"n": 0}

        def llm_calls_release_isolation(messages, tools=None):
            step["n"] += 1
            if step["n"] == 1:
                return {
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "function": {
                                    "name": "tool_wazuh_endpoint_response",
                                    "arguments": {
                                        "agent_id": "003",
                                        "action": "release_isolation",
                                        "file_path": r"c:\users\victim2\downloads\wannacry.bin",
                                        "reason": "Static file only — open revert ticket for operator review",
                                    },
                                }
                            }
                        ],
                    }
                }
            return {
                "message": {
                    "role": "assistant",
                    "content": '{"verdict": "TRUE POSITIVE", "mitre": [], "threat_intelligence": "MALICIOUS", "reasoning": "Đã tạo đề xuất gỡ cô lập mạng chờ duyệt."}',
                }
            }

        def fake_phase1(**kwargs):
            STATE["endpoint_containment"]["003"] = {
                "agent_id": "003",
                "victim_ip": "192.168.45.17",
                "isolation_status": "TEMP_ISOLATED",
                "file_quarantined": True,
                "quarantined_file": kwargs.get("file_path"),
                "quarantined_files": [kwargs.get("file_path")],
                "source_case_id": kwargs.get("case_id", ""),
                "case_ids": [kwargs.get("case_id")] if kwargs.get("case_id") else [],
            }
            return {
                "executed": True,
                "quarantined_file": kwargs.get("file_path"),
                "killed_process": None,
            }

        with patch(
            "core.controller.tool_check_file_hash",
            return_value="[TI Hash] CIRCL KnownMalicious (malshare.com). Verdict: MALICIOUS",
        ), patch("core.controller.validate_target_agent", return_value=(True, "003")), patch(
            "core.controller.execute_phase1_fast_containment", side_effect=fake_phase1
        ), patch("core.controller.tool_wazuh_endpoint_response") as mock_ep_resp, patch.dict(
            TOOLS_MAP, {"tool_wazuh_endpoint_response": mock_ep_resp}
        ), patch(
            "core.controller.call_ollama", side_effect=llm_calls_release_isolation
        ), patch(
            "core.controller.save_persistent_state"
        ), patch(
            "core.case_manager.save_persistent_state"
        ):
            run_agent_loop(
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
                    "file_path": r"c:\users\victim2\downloads\wannacry.bin",
                    "event_type": "added",
                    "primary_hash": wc_sha,
                }
            )

        mock_ep_resp.assert_not_called()
        self.assertEqual(STATE["endpoint_containment"]["003"]["isolation_status"], "TEMP_ISOLATED")
        iso_dec = next(
            d for d in STATE["tactical_decisions"]
            if d.get("control_key") == "ENDPOINT_ISOLATION:003" and d.get("status") == "ACTIVE"
        )
        self.assertIsNotNone(iso_dec.get("pending_revert_proposal"))
        self.assertEqual(iso_dec["pending_revert_proposal"].get("reason"), "Static file only — open revert ticket for operator review")
        self.assertIn("Chờ xác nhận", STATE["decisions"][0]["endpoint_response"])


if __name__ == "__main__":
    unittest.main()
