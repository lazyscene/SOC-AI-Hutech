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
from core.case_manager import finalize_case_analysis, ingest_alert_into_case  # noqa: E402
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


if __name__ == "__main__":
    unittest.main()
