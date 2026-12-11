import os, sys, unittest
from unittest.mock import patch

os.environ["SOC_DISABLE_STATE_PERSISTENCE"] = "1"
AGENT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "agent"))
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

from core.case_manager import finalize_case_analysis, ingest_alert_into_case
from core.controller import replay_case_alerts, run_agent_loop, try_start_case_replay
from core.safety_gate import reset_safety_rate_limits
from web.state import STATE


class TestFindingControllerAndReplay(unittest.TestCase):
    def setUp(self):
        reset_safety_rate_limits()
        STATE["cases"] = []
        STATE["decisions"].clear()
        STATE["stats"]["blocked_ips"] = []

    def test_live_turn_only_has_blocked_ip_3a_does_not_taint_secondary_finding_or_replay(self):
        STATE["stats"]["blocked_ips"] = ["192.168.63.148"]
        with patch("core.controller.tool_check_ip_reputation", return_value="[TI] Benign telemetry / INFO"), \
             patch("core.controller.call_ollama", return_value={"message": {"role": "assistant", "content": '{"verdict": "FALSE POSITIVE", "mitre": [], "threat_intelligence": "Normal", "reasoning": "Harmless keepalive"}'}}), \
             patch("core.controller.save_persistent_state"), patch("core.case_manager.save_persistent_state"):
            run_agent_loop({"source": "pfSense / Suricata Syslog", "rule_id": "100200", "level": 4, "title": "Suricata NIDS: ET INFO External Check", "src_ip": "192.168.63.148", "victim_ip": "192.168.214.10"})
        case_obj = STATE["cases"][0]
        self.assertEqual(case_obj["verdict"], "FALSE POSITIVE")
        with patch("core.controller.tool_check_ip_reputation", return_value="[TI] Benign"), \
             patch("core.controller.call_ollama", return_value={"message": {"role": "assistant", "content": '{"verdict": "FALSE POSITIVE", "mitre": [], "threat_intelligence": "Normal", "reasoning": "Replay stays FP"}'}}), \
             patch("core.controller.save_persistent_state"), patch("core.case_manager.save_persistent_state"):
            replay_case_alerts(case_obj["id"])
        self.assertEqual(case_obj["verdict"], "FALSE POSITIVE")

    def test_single_finding_replay_preserves_sibling_and_priority_queue_drains_midflight_finding(self):
        with patch("core.case_manager.save_persistent_state"):
            r1 = ingest_alert_into_case({"source": "pfSense", "rule_id": "100101", "level": 7, "title": "pfSense Block", "src_ip": "192.168.63.149", "victim_ip": "192.168.214.10", "dest_port": 22}, now_ts=100.0)
            cid = r1["case"]["id"]
            finalize_case_analysis(cid, verdict="TRUE POSITIVE", mitre_tags=["T1046 - Network Service Discovery"], summary_text="Port scan", finding_id=r1["finding_id"])
            r2 = ingest_alert_into_case({"source": "pfSense / Suricata Syslog", "rule_id": "100200", "level": 12, "title": "Suricata NIDS: ET EXPLOIT SQLi", "src_ip": "192.168.63.149", "victim_ip": "192.168.214.10", "mitre": ["T1190"]}, now_ts=110.0)
            finalize_case_analysis(cid, verdict="TRUE POSITIVE", mitre_tags=["T1190 - Exploit Public-Facing Application"], summary_text="SQLi", finding_id=r2["finding_id"])

        with patch("core.controller.tool_check_ip_reputation", return_value="Clean"), \
             patch("core.controller.call_ollama", return_value={"message": {"role": "assistant", "content": '{"verdict": "FALSE POSITIVE", "mitre": [], "threat_intelligence": "Clean", "reasoning": "Single finding demoted"}'}}), \
             patch("core.controller.save_persistent_state"), patch("core.case_manager.save_persistent_state"):
            replayed = replay_case_alerts(cid, finding_id=r1["finding_id"])
        self.assertEqual(replayed, 1)
        self.assertEqual(r1["case"]["findings"][0]["verdict"], "FALSE POSITIVE")
        self.assertEqual(r1["case"]["findings"][1]["verdict"], "TRUE POSITIVE")
        self.assertEqual(r1["case"]["seen_mitre_ids"], ["T1190"])
        ok_bad, busy_bad, _ = try_start_case_replay(cid, finding_id="FND-MISSING")
        self.assertFalse(ok_bad or busy_bad)
        r1["case"]["is_analyzing"] = True
        ok_busy, is_busy, _ = try_start_case_replay(cid, finding_id=r1["finding_id"])
        self.assertFalse(ok_busy)
        self.assertTrue(is_busy)

        STATE["cases"] = []
        def midflight_enqueues_sqli(*args, **kwargs):
            ingest_alert_into_case({"source": "pfSense / Suricata Syslog", "rule_id": "100200", "level": 12, "title": "Suricata NIDS: ET EXPLOIT SQLi Midflight", "src_ip": "192.168.63.150", "victim_ip": "192.168.214.10"}, now_ts=120.0)
            return {"message": {"role": "assistant", "content": '{"verdict": "SUSPICIOUS", "mitre": ["T1046"], "threat_intelligence": "WAN", "reasoning": "Scan"}'}}
        with patch("core.controller.tool_check_ip_reputation", return_value="Clean"), \
             patch("core.controller.tool_block_firewall_ip", return_value="Thành công (Mock)"), \
             patch("core.controller.call_ollama", side_effect=midflight_enqueues_sqli), \
             patch("core.controller.threading.Thread") as mock_thread, \
             patch("core.controller.save_persistent_state"), patch("core.case_manager.save_persistent_state"):
            run_agent_loop({"source": "pfSense", "rule_id": "100101", "level": 7, "title": "pfSense Block", "src_ip": "192.168.63.150", "victim_ip": "192.168.214.10", "dest_port": 22})
        self.assertTrue(mock_thread.called)
        self.assertEqual(mock_thread.call_args.kwargs["args"][0].get("_target_finding_id"), STATE["cases"][0]["findings"][1]["id"])
