"""Unit Tests for MITRE Extraction, Structured AI Output, and Case Replay Reset (Step 1)."""

import json
import os
import sys
import threading
import time
import unittest
from collections import deque
from unittest.mock import patch

os.environ["SOC_DISABLE_STATE_PERSISTENCE"] = "1"

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
AGENT_DIR = os.path.join(REPO_ROOT, "agent")
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

from core.case_features import (  # noqa: E402
    compute_case_features,
    extract_network_packet_info,
    format_features_for_prompt,
    record_network_event,
    reset_feature_tracker,
)
from core.case_manager import finalize_case_analysis, ingest_alert_into_case  # noqa: E402
from core.controller import replay_case_alerts, run_agent_loop  # noqa: E402
from core.parsers import (  # noqa: E402
    extract_mitre_tags,
    format_structured_summary,
    parse_structured_ai_output,
    parse_verdict,
)
from core.safety_gate import reset_safety_rate_limits  # noqa: E402
from tools.threat_intel_tools import TI_CACHE  # noqa: E402
from watchers.tailers import last_alert_time, process_alert_event  # noqa: E402
from web.state import STATE, get_agent_memory_context  # noqa: E402


class TestStep1MitreAndStructuredOutput(unittest.TestCase):
    def setUp(self):
        reset_safety_rate_limits()
        reset_feature_tracker()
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
        STATE["pfsense_block_details"] = {}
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

    def test_parse_structured_ai_output_variants_and_summary(self):
        raw_json = json.dumps(
            {
                "verdict": "TRUE POSITIVE",
                "mitre": ["T1046"],
                "threat_intelligence": "IP 192.168.63.148 SUSPICIOUS / ATTACKER",
                "reasoning": "Quet nhieu cong tu mang WAN.",
            },
            ensure_ascii=False,
        )
        parsed_raw = parse_structured_ai_output(raw_json)
        self.assertIsNotNone(parsed_raw)
        self.assertEqual(parsed_raw["verdict"], "TRUE POSITIVE")
        self.assertEqual(parsed_raw["mitre"], ["T1046"])

        fenced = (
            "Thinking Process:\n"
            "* Analyzing tool output...\n"
            "```json\n"
            '{"verdict": "UNKNOWN", "mitre": [], "threat_intelligence": "404 Not Found", "reasoning": "Khong du bang chung de ket luan TRUE POSITIVE."}\n'
            "```\n"
        )
        parsed_fenced = parse_structured_ai_output(fenced)
        self.assertIsNotNone(parsed_fenced)
        self.assertEqual(parsed_fenced["verdict"], "UNKNOWN")
        self.assertEqual(parsed_fenced["mitre"], [])
        self.assertEqual(parse_verdict(fenced, is_fim=True), "UNKNOWN")

        mixed_prose = (
            'Tool log: {"ip": "192.168.63.148"}\n'
            'Ket luan cuoi cung: {"verdict": "SUSPICIOUS", "mitre": ["T1110"], "reasoning": "Thu dang nhap nhieu lan."}'
        )
        parsed_mixed = parse_structured_ai_output(mixed_prose)
        self.assertIsNotNone(parsed_mixed)
        self.assertEqual(parsed_mixed["verdict"], "SUSPICIOUS")
        self.assertEqual(parsed_mixed["mitre"], ["T1110"])
        self.assertEqual(parse_verdict(mixed_mixed := mixed_prose), "SUSPICIOUS")
        self.assertEqual(parse_verdict(mixed_mixed), "SUSPICIOUS")

        summary = format_structured_summary(parsed_raw, raw_json)
        self.assertIn("Phán quyết: TRUE POSITIVE", summary)
        self.assertIn("T1046 - Network Service Discovery", summary)
        self.assertIn("Quet nhieu cong tu mang WAN.", summary)
        self.assertNotIn("{", summary)

        broken = '{"verdict": "TRUE POSITIVE", "mitre": ["T1046"'
        self.assertIsNone(parse_structured_ai_output(broken))
        self.assertEqual(format_structured_summary(None, "Fallback markdown"), "Fallback markdown")

    def test_extract_mitre_tags_json_ignores_exploratory_tools_and_reasoning(self):
        ai_json = json.dumps(
            {
                "verdict": "TRUE POSITIVE",
                "mitre": ["T1046"],
                "threat_intelligence": "External WAN IP",
                "reasoning": "Khong phai T1021 hay T1078 vi khong co xac thuc L7.",
            }
        )
        tool_hist = [
            {
                "role": "tool",
                "name": "tool_lookup_mitre_attack",
                "content": "[MITRE ATT&CK] [T1021 - Remote Services] | ...",
            },
            {
                "role": "tool",
                "name": "tool_lookup_mitre_attack",
                "content": "[MITRE ATT&CK] [T1078 - Valid Accounts] | ...",
            },
        ]
        tags = extract_mitre_tags(ai_json, alert_mitre=None, tool_history=tool_hist)
        self.assertEqual(tags, ["T1046 - Network Service Discovery"])

        empty_mitre_json = json.dumps(
            {
                "verdict": "UNKNOWN",
                "mitre": [],
                "reasoning": "Mentions T1021 in reasoning only.",
            }
        )
        tags_empty = extract_mitre_tags(empty_mitre_json, alert_mitre=["T1190"], tool_history=tool_hist)
        self.assertEqual(tags_empty, ["T1190 - Exploit Public-Facing Application"])

        non_kb_json = json.dumps({"verdict": "SUSPICIOUS", "mitre": ["T1595"], "reasoning": "Scanning"})
        self.assertEqual(extract_mitre_tags(non_kb_json), ["T1595"])

    def test_extract_mitre_tags_fallback_negation_stripping(self):
        self.assertEqual(extract_mitre_tags("Day la hoat dong binh thuong, không phải T1021."), [])
        self.assertEqual(
            extract_mitre_tags("không phải T1021 mà là T1046"),
            ["T1046 - Network Service Discovery"],
        )
        self.assertEqual(
            extract_mitre_tags("không có bằng chứng cho T1021, T1078 tu IP 192.168.63.148."),
            [],
        )
        self.assertEqual(
            extract_mitre_tags("không có bằng chứng cho T1021, T1078, nhưng phát hiện T1046"),
            ["T1046 - Network Service Discovery"],
        )
        self.assertEqual(extract_mitre_tags("This is not T1021."), [])
        self.assertEqual(
            extract_mitre_tags("not T1021 but T1046"),
            ["T1046 - Network Service Discovery"],
        )
        self.assertEqual(
            extract_mitre_tags("not T1021, instead T1046"),
            ["T1046 - Network Service Discovery"],
        )
        self.assertEqual(
            extract_mitre_tags("No evidence of T1021, T1078; Hash 404 Not Found, detected T1190"),
            ["T1190 - Exploit Public-Facing Application"],
        )
        self.assertEqual(
            extract_mitre_tags("T1021 (không xác nhận), T1046"),
            ["T1046 - Network Service Discovery"],
        )

    def test_replay_old_case_clears_stale_mitre_while_preserving_non_100101_rule_mitre(self):
        # Alert 1: non-100101 rule with genuine rule-native MITRE T1190
        r1 = ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100205",
                "level": 10,
                "title": "Suricata NIDS: ET EXPLOIT Attempt",
                "src_ip": "192.168.63.148",
                "dest_ip": "192.168.63.134",
                "victim_ip": "192.168.214.10",
                "mitre": ["T1190"],
            },
            now_ts=1700200000.0,
        )
        case_obj = r1["case"]
        case_id = case_obj["id"]

        # Alert 2: generic pfSense 100101 alert (if it ever carried polluted mitre, reset in finalize_case_analysis ignores 100101)
        ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100101",
                "level": 5,
                "title": "pfSense firewall blocked traffic from 192.168.63.148 to 192.168.63.134.",
                "src_ip": "192.168.63.148",
                "dest_ip": "192.168.63.134",
                "victim_ip": "192.168.214.10",
                "mitre": ["T1078"],
            },
            now_ts=1700200005.0,
        )

        # Pollute old case with stale T1021 / T1078
        finalize_case_analysis(
            case_id,
            verdict="TRUE POSITIVE",
            mitre_tags=["T1021 - Remote Services", "T1078 - Valid Accounts"],
            summary_text="Old polluted summary",
        )
        self.assertIn("T1021", case_obj["seen_mitre_ids"])
        self.assertIn("T1078", case_obj["seen_mitre_ids"])

        # Direct reset_mitre_tags=True test without resetting verdict_history
        finalize_case_analysis(
            case_id,
            verdict="TRUE POSITIVE",
            mitre_tags=["T1046 - Network Service Discovery"],
            summary_text="Refreshed summary",
            reset_mitre_tags=True,
        )
        self.assertNotIn("T1021", case_obj["seen_mitre_ids"])
        self.assertNotIn("T1078", case_obj["seen_mitre_ids"])
        self.assertIn("T1190", case_obj["seen_mitre_ids"])
        self.assertIn("T1046", case_obj["seen_mitre_ids"])
        self.assertTrue(any("T1190" in t for t in case_obj["mitre_tags"]))
        self.assertTrue(any("T1046" in t for t in case_obj["mitre_tags"]))
        self.assertFalse(any("T1021" in t or "T1078" in t for t in case_obj["mitre_tags"]))

        # Clear synthetic mitre on 100101 alert to match real pfSense 100101 alerts, and re-pollute case MITRE fields
        for a in case_obj["incident_alerts"]:
            if str(a.get("rule_id")) == "100101":
                a["mitre"] = None
        case_obj["mitre_tags"].extend(["T1021 - Remote Services", "T1078 - Valid Accounts"])
        case_obj["seen_mitre_ids"].extend(["T1021", "T1078"])

        call_state = {"n": 0}

        def fake_ollama(messages, tools=None):
            call_state["n"] += 1
            if tools and call_state["n"] % 2 == 1:
                return {
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "function": {
                                    "name": "tool_lookup_mitre_attack",
                                    "arguments": {"technique_id_or_keyword": "T1021"},
                                }
                            }
                        ],
                    }
                }
            return {
                "message": {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "verdict": "TRUE POSITIVE",
                            "mitre": ["T1046"],
                            "threat_intelligence": "IP thuoc mang WAN tan cong",
                            "reasoning": "Quet cong tu 192.168.63.148, khong phai T1021 hay T1078.",
                        },
                        ensure_ascii=False,
                    ),
                }
            }

        with patch("core.controller.call_ollama", side_effect=fake_ollama), patch(
            "core.controller.tool_check_ip_reputation",
            return_value="[TI Public IP] 192.168.63.148 Verdict: SUSPICIOUS / ATTACKER",
        ), patch("core.controller.tool_block_firewall_ip") as mock_block, patch(
            "core.controller.save_persistent_state"
        ), patch(
            "core.case_manager.save_persistent_state"
        ):
            replayed = replay_case_alerts(case_id)

        self.assertEqual(replayed, 2)
        mock_block.assert_not_called()
        self.assertEqual(case_obj["verdict"], "TRUE POSITIVE")
        self.assertNotIn("T1021", case_obj["seen_mitre_ids"])
        self.assertNotIn("T1078", case_obj["seen_mitre_ids"])
        self.assertIn("T1190", case_obj["seen_mitre_ids"])
        self.assertIn("T1046", case_obj["seen_mitre_ids"])
        self.assertFalse(any("T1021" in t or "T1078" in t for t in case_obj["mitre_tags"]))
        self.assertIn("Phán quyết: TRUE POSITIVE", case_obj["summary"])
        self.assertIn("Quet cong tu 192.168.63.148", case_obj["summary"])
        self.assertNotIn("{", case_obj["summary"])
        self.assertIn(STATE["decisions"][0]["summary"], case_obj["summary"])

    def test_controller_stores_formatted_summary_from_json_response(self):
        def fake_ollama(messages, tools=None):
            return {
                "message": {
                    "role": "assistant",
                    "content": (
                        "```json\n"
                        + json.dumps(
                            {
                                "verdict": "SUSPICIOUS",
                                "mitre": ["T1046"],
                                "threat_intelligence": "IP nghi van quet mang",
                                "reasoning": "Phat hien nhieu goi SYN toi nhieu cong dich vu.",
                            },
                            ensure_ascii=False,
                        )
                        + "\n```"
                    ),
                }
            }

        with patch("core.controller.call_ollama", side_effect=fake_ollama), patch(
            "core.controller.tool_check_ip_reputation",
            return_value="[TI Private IP] 10.0.0.50 Verdict: SUSPICIOUS",
        ), patch("core.controller.save_persistent_state"), patch("core.case_manager.save_persistent_state"):
            run_agent_loop(
                {
                    "source": "pfSense / Suricata Syslog",
                    "rule_id": "100101",
                    "level": 5,
                    "title": "pfSense firewall blocked traffic from 10.0.0.50 to 192.168.214.10.",
                    "src_ip": "10.0.0.50",
                    "dest_ip": "192.168.214.10",
                    "victim_ip": "192.168.214.10",
                }
            )

        self.assertEqual(len(STATE["cases"]), 1)
        case_obj = STATE["cases"][0]
        self.assertEqual(case_obj["verdict"], "SUSPICIOUS")
        self.assertEqual(case_obj["mitre_tags"], ["T1046 - Network Service Discovery"])
        self.assertIn("Phán quyết: SUSPICIOUS", case_obj["summary"])
        self.assertIn("Phat hien nhieu goi SYN toi nhieu cong dich vu.", case_obj["summary"])
        self.assertNotIn("{", case_obj["summary"])
        self.assertEqual(STATE["decisions"][0]["summary"], case_obj["summary"])


class TestStep2CaseFeaturesAndTailerHook(unittest.TestCase):
    def setUp(self):
        reset_safety_rate_limits()
        reset_feature_tracker()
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
        STATE["pfsense_block_details"] = {}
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

    def _make_filterlog_alert(self, alert_id: str, src_ip: str, dst_ip: str, sport: int, dport: int, flags: str = "S", proto: str = "tcp") -> dict:
        full_log = (
            f"Dec 10 18:12:46 filterlog[40154]: 1,10,,1000000103,em0,match,block,in,4,0x0,,47,3658,0,none,6,"
            f"{proto},44,{src_ip},{dst_ip},{sport},{dport},0,{flags},3410789145,,1024,,mss"
        )
        return {
            "id": alert_id,
            "rule": {
                "id": "100101",
                "level": 7,
                "description": f"pfSense firewall blocked traffic from {src_ip} to {dst_ip}.",
                "groups": ["firewall", "pfsense", "firewall_block"],
            },
            "agent": {"id": "000", "name": "wazuh-manager", "ip": "unknown"},
            "data": {"srcip": src_ip, "dstip": dst_ip},
            "full_log": full_log,
        }

    def test_extract_network_packet_info_variants(self):
        v4_syn = self._make_filterlog_alert("a1", "192.168.63.148", "192.168.63.134", 57396, 21, flags="S")
        p_syn = extract_network_packet_info(v4_syn, v4_syn["full_log"])
        self.assertTrue(p_syn["is_filterlog"])
        self.assertEqual(p_syn["action"], "block")
        self.assertEqual(p_syn["proto"], "tcp")
        self.assertEqual(p_syn["src_ip"], "192.168.63.148")
        self.assertEqual(p_syn["dest_ip"], "192.168.63.134")
        self.assertEqual(p_syn["src_port"], 57396)
        self.assertEqual(p_syn["dest_port"], 21)
        self.assertEqual(p_syn["tcp_flags"], "S")
        self.assertTrue(p_syn["is_tcp_syn"])

        v4_sa = self._make_filterlog_alert("a2", "192.168.63.148", "192.168.63.134", 57396, 443, flags="SA")
        p_sa = extract_network_packet_info(v4_sa, v4_sa["full_log"])
        self.assertFalse(p_sa["is_tcp_syn"])

        v6_log = "Dec 10 18:12:46 filterlog[40154]: 1,10,,100,em0,match,block,in,6,0x00,0x0,64,tcp,6,44,2001:db8::1,2001:db8::2,44444,8443,0,S"
        p_v6 = extract_network_packet_info(full_log=v6_log)
        self.assertTrue(p_v6["is_filterlog"])
        self.assertEqual(p_v6["src_ip"], "2001:db8::1")
        self.assertEqual(p_v6["dest_ip"], "2001:db8::2")
        self.assertEqual(p_v6["src_port"], 44444)
        self.assertEqual(p_v6["dest_port"], 8443)
        self.assertTrue(p_v6["is_tcp_syn"])

        suri_alert = {
            "data": {"srcip": "192.168.63.140", "dstip": "192.168.214.10"},
            "full_log": "12/10/2026-18:00:00.000 [**] [1:2013504:6] ET POLICY [**] {TCP} 192.168.63.140:51234 -> 192.168.214.10:80",
        }
        p_suri = extract_network_packet_info(suri_alert, suri_alert["full_log"])
        self.assertFalse(p_suri["is_filterlog"])
        self.assertEqual(p_suri["proto"], "tcp")
        self.assertEqual(p_suri["dest_port"], 80)
        self.assertFalse(p_suri["is_tcp_syn"])

    def test_tailer_records_10_distinct_ports_in_under_1s_despite_cooldown(self):
        ports = [21, 22, 23, 25, 53, 80, 110, 139, 443, 445]
        timestamps = [1700300000.0 + (i * 0.08) for i in range(10)]
        seen_ids = deque(maxlen=500)
        events = []

        with patch("watchers.tailers.threading.Thread") as mock_thread, patch(
            "watchers.tailers.time.time", side_effect=timestamps
        ):
            for idx, port in enumerate(ports):
                ev = process_alert_event(
                    self._make_filterlog_alert(f"scan-{idx}", "192.168.63.148", "192.168.63.134", 50000 + idx, port, flags="S"),
                    is_historical=False,
                    seen_ids=seen_ids,
                )
                events.append(ev)

        self.assertIsNotNone(events[0])
        self.assertEqual(sum(1 for e in events if e is not None), 1)
        self.assertEqual(mock_thread.call_count, 1)

        feats = compute_case_features(src_ip="192.168.63.148", now_ts=timestamps[-1] + 0.05)
        self.assertEqual(feats["domain"], "NETWORK")
        self.assertEqual(feats["unique_dest_ports_count"], 10)
        self.assertEqual(feats["unique_dest_ports"], sorted(ports))
        self.assertEqual(feats["unique_dest_ips_count"], 1)
        self.assertEqual(feats["live_event_count"], 10)
        self.assertEqual(feats["alert_count"], 10)
        self.assertEqual(feats["syn_count"], 10)
        self.assertEqual(feats["syn_ratio"], 1.0)
        self.assertAlmostEqual(feats["duration_seconds"], 0.72, places=2)
        self.assertGreater(feats["packets_per_second"], 10.0)

        prompt_txt = format_features_for_prompt(feats)
        self.assertIn("10", prompt_txt)
        self.assertNotIn("port scan", prompt_txt.lower())
        self.assertNotIn("quét cổng", prompt_txt.lower())
        self.assertNotRegex(prompt_txt, r"\bT1\d{3}\b")

    def test_tailer_records_10_packets_to_single_port_gives_count_1(self):
        timestamps = [1700300100.0 + (i * 0.05) for i in range(10)]
        seen_ids = deque(maxlen=500)

        with patch("watchers.tailers.threading.Thread") as mock_thread, patch(
            "watchers.tailers.time.time", side_effect=timestamps
        ):
            for idx in range(10):
                process_alert_event(
                    self._make_filterlog_alert(f"ssh-{idx}", "192.168.63.149", "192.168.63.134", 51000 + idx, 22, flags="S"),
                    is_historical=False,
                    seen_ids=seen_ids,
                )

        self.assertEqual(mock_thread.call_count, 1)
        feats = compute_case_features(src_ip="192.168.63.149", now_ts=timestamps[-1] + 0.05)
        self.assertEqual(feats["unique_dest_ports_count"], 1)
        self.assertEqual(feats["unique_dest_ports"], [22])
        self.assertEqual(feats["sample_dest_ports"], [22])
        self.assertEqual(feats["live_event_count"], 10)
        self.assertEqual(feats["alert_count"], 10)
        self.assertEqual(feats["syn_count"], 10)
        self.assertEqual(feats["syn_ratio"], 1.0)

    def test_historical_case_0085_like_alerts_and_bounded_caps(self):
        # Historical case with no live events in sliding window: must compute accurate stats from incident_alerts
        ports = [21, 22, 23, 25, 53, 80, 110, 125, 139, 143, 222, 443, 445, 524, 993, 3306, 3389, 8080]
        historical_alerts = []
        base_ts = 1796951567.0
        for idx, p in enumerate(ports):
            historical_alerts.append(
                {
                    "alert_id": f"ALT-0085-{idx + 1:03d}",
                    "rule_id": "100101",
                    "src_ip": "192.168.63.148",
                    "dest_ip": "192.168.63.134",
                    "victim_ip": "192.168.214.10",
                    "captured_at_ts": base_ts + idx * 2.0,
                    "full_log": (
                        f"Dec 10 18:12:46 filterlog[40154]: 1,10,,1000000103,em0,match,block,in,4,0x0,,47,3658,0,none,6,"
                        f"tcp,44,192.168.63.148,192.168.63.134,{57000 + idx},{p},0,S,3410789145,,1024,,mss"
                    ),
                }
            )
        case_0085 = {
            "id": "CASE-0085",
            "domain": "NETWORK",
            "src_ip": "192.168.63.148",
            "victim_ips": ["192.168.63.134", "192.168.214.10"],
            "alert_count": len(historical_alerts),
            "seen_rule_ids": ["100101"],
            "incident_alerts": historical_alerts,
            "created_at_ts": base_ts,
            "last_alert_ts": base_ts + (len(ports) - 1) * 2.0,
        }

        with patch.dict(os.environ, {"SOC_FEATURE_MAX_STORED_PORTS": "12", "SOC_FEATURE_SAMPLE_PORTS_LIMIT": "5"}):
            feats = compute_case_features(case_obj=case_0085, now_ts=base_ts + 5000.0)

        self.assertEqual(feats["unique_dest_ports_count"], len(ports))
        self.assertEqual(len(feats["unique_dest_ports"]), 12)
        self.assertEqual(len(feats["sample_dest_ports"]), 5)
        self.assertEqual(feats["sample_dest_ports"], [21, 22, 23, 25, 53])
        self.assertEqual(feats["alert_count"], len(ports))
        self.assertEqual(feats["live_event_count"], 0)
        self.assertEqual(feats["syn_count"], len(ports))
        self.assertEqual(feats["syn_ratio"], 1.0)
        self.assertEqual(feats["distinct_rules"], ["100101"])
        self.assertAlmostEqual(feats["duration_seconds"], 34.0, places=2)

        # Sliding window bounds & LRU IP eviction check
        with patch.dict(
            os.environ,
            {
                "SOC_FEATURE_MAX_TRACKED_IPS": "2",
                "SOC_FEATURE_MAX_RECORDS_PER_IP": "3",
                "SOC_FEATURE_WINDOW_SECONDS": "10",
            },
        ):
            reset_feature_tracker()
            for p in [1001, 1002, 1003, 1004]:
                record_network_event("10.0.0.1", dest_ip="10.0.0.2", dest_port=p, proto="tcp", tcp_flags="S", ts=2000.0)
            record_network_event("10.0.0.3", dest_ip="10.0.0.2", dest_port=80, proto="tcp", tcp_flags="S", ts=2001.0)
            record_network_event("10.0.0.4", dest_ip="10.0.0.2", dest_port=443, proto="tcp", tcp_flags="S", ts=2002.0)

            # 10.0.0.1 was LRU-evicted once 3rd distinct IP arrived
            f1 = compute_case_features(src_ip="10.0.0.1", now_ts=2003.0)
            self.assertEqual(f1["live_event_count"], 0)
            f3 = compute_case_features(src_ip="10.0.0.3", now_ts=2003.0)
            self.assertEqual(f3["live_event_count"], 1)

        # Endpoint case stats & neutral formatting
        ep_case = {
            "id": "CASE-0090",
            "domain": "ENDPOINT",
            "alert_count": 2,
            "seen_rule_ids": ["554", "92001"],
            "seen_file_paths": ["/tmp/a.sh", "/tmp/b.sh"],
            "seen_hashes": ["abc123"],
            "seen_processes": ["/bin/bash"],
            "created_at_ts": 3000.0,
            "last_alert_ts": 3010.0,
        }
        ep_feats = compute_case_features(case_obj=ep_case, now_ts=3015.0)
        self.assertEqual(ep_feats["domain"], "ENDPOINT")
        self.assertEqual(ep_feats["unique_file_paths_count"], 2)
        self.assertEqual(ep_feats["unique_hashes_count"], 1)
        self.assertEqual(ep_feats["unique_processes_count"], 1)
        ep_prompt = format_features_for_prompt(ep_feats)
        self.assertIn("2 đường dẫn tệp", ep_prompt)
        self.assertNotRegex(ep_prompt, r"\bT1\d{3}\b")
        self.assertNotIn("port scan", ep_prompt.lower())


class TestStep3FeaturePersistenceAndPrompt(unittest.TestCase):
    def setUp(self):
        reset_safety_rate_limits()
        reset_feature_tracker()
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
        STATE["pfsense_block_details"] = {}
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

    def _make_filterlog_alert(self, alert_id: str, src_ip: str, dst_ip: str, sport: int, dport: int) -> dict:
        return {
            "id": alert_id,
            "rule": {
                "id": "100101",
                "level": 7,
                "description": f"pfSense firewall blocked traffic from {src_ip} to {dst_ip}.",
                "groups": ["firewall", "pfsense", "firewall_block"],
            },
            "agent": {"id": "000", "name": "wazuh-manager", "ip": "unknown"},
            "data": {"srcip": src_ip, "dstip": dst_ip},
            "full_log": (
                f"Dec 10 18:12:46 filterlog[40154]: 1,10,,1000000103,em0,match,block,in,4,0x0,,47,3658,0,none,6,"
                f"tcp,44,{src_ip},{dst_ip},{sport},{dport},0,S,3410789145,,1024,,mss"
            ),
        }

    def test_nmap_filterlog_persists_bounded_features_populates_memory_and_injects_prompt(self):
        ports = [21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3306, 3389]
        seen_ids = deque(maxlen=500)
        captured_thread_args = []

        with patch("watchers.tailers.threading.Thread") as mock_thread:
            for idx, port in enumerate(ports):
                process_alert_event(
                    self._make_filterlog_alert(f"step3-scan-{idx}", "192.168.63.148", "192.168.63.134", 52000 + idx, port),
                    is_historical=False,
                    seen_ids=seen_ids,
                )
            self.assertEqual(mock_thread.call_count, 1)
            captured_thread_args.append(mock_thread.call_args.kwargs["args"][0])

        captured_messages = []

        def fake_ollama(messages, tools=None):
            captured_messages.extend(messages)
            return {
                "message": {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "verdict": "TRUE POSITIVE",
                            "mitre": ["T1046"],
                            "threat_intelligence": "External WAN IP",
                            "reasoning": "12 cong dich bi tham do bang goi TCP SYN.",
                        },
                        ensure_ascii=False,
                    ),
                }
            }

        with patch.dict(os.environ, {"SOC_FEATURE_MAX_STORED_PORTS": "10"}), patch(
            "core.controller.call_ollama", side_effect=fake_ollama
        ), patch(
            "core.controller.tool_check_ip_reputation",
            return_value="[TI Public IP] 192.168.63.148 Verdict: SUSPICIOUS / ATTACKER",
        ), patch(
            "core.controller.tool_block_firewall_ip",
            return_value="Thành công: Đã thêm IP 192.168.63.148 vào SOC_BLOCKLIST",
        ), patch(
            "core.controller.save_persistent_state"
        ), patch(
            "core.case_manager.save_persistent_state"
        ):
            run_agent_loop(captured_thread_args[0])

        self.assertEqual(len(STATE["cases"]), 1)
        case_obj = STATE["cases"][0]
        feats = case_obj.get("features", {})
        self.assertEqual(feats["unique_dest_ports_count"], 12)
        self.assertEqual(len(feats["unique_dest_ports"]), 10)
        self.assertEqual(feats["syn_count"], 12)
        self.assertEqual(feats["syn_ratio"], 1.0)

        mem_ctx = get_agent_memory_context(src_ip="192.168.63.148", case_id=case_obj["id"])
        self.assertIn("[Case Memory]", mem_ctx)
        self.assertIn("12 cổng đích khác nhau", mem_ctx)
        self.assertNotIn("port scan", mem_ctx.lower())

        sys_prompt = captured_messages[0]["content"]
        user_prompt = captured_messages[1]["content"]
        self.assertIn("L3/L4", sys_prompt)
        for forbidden_lit in ("T1021", "T1078", "T1505.003", "T1046"):
            self.assertNotIn(forbidden_lit, sys_prompt)
        self.assertIn("[Thong ke dac trung ky thuat (Facts Only)]", user_prompt)
        self.assertIn("12 cổng đích khác nhau", user_prompt)
        self.assertIn("21, 22, 23", user_prompt)

    def test_manual_replay_injects_objective_audit_instruction_ignoring_blocklist_as_fp(self):
        STATE["stats"]["blocked_ips"] = ["192.168.63.148"]
        STATE["pfsense_block_details"] = {"192.168.63.148": "AI SOC blocked: TRUE POSITIVE"}

        ports = [21, 22, 23, 25, 80, 443]
        case_id = None
        for idx, port in enumerate(ports):
            res = ingest_alert_into_case(
                {
                    "source": "pfSense / Suricata Syslog",
                    "rule_id": "100101",
                    "level": 7,
                    "title": "pfSense firewall blocked traffic from 192.168.63.148 to 192.168.63.134.",
                    "src_ip": "192.168.63.148",
                    "dest_ip": "192.168.63.134",
                    "victim_ip": "192.168.214.10",
                    "full_log": (
                        f"Dec 10 18:12:46 filterlog[40154]: 1,10,,1000000103,em0,match,block,in,4,0x0,,47,3658,0,none,6,"
                        f"tcp,44,192.168.63.148,192.168.63.134,{53000 + idx},{port},0,S,3410789145,,1024,,mss"
                    ),
                },
                now_ts=1700400000.0 + idx * 2.0,
            )
            case_id = res["case"]["id"]

        captured_prompts = []

        def fake_ollama(messages, tools=None):
            captured_prompts.append(messages[1]["content"])
            return {
                "message": {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "verdict": "TRUE POSITIVE",
                            "mitre": ["T1046"],
                            "threat_intelligence": "IP da bi chan trong SOC_BLOCKLIST",
                            "reasoning": "Replay xac nhan hanh vi tham do nhieu cong.",
                        },
                        ensure_ascii=False,
                    ),
                }
            }

        with patch("core.controller.call_ollama", side_effect=fake_ollama), patch(
            "core.controller.tool_check_ip_reputation",
            return_value="[TI Public IP] 192.168.63.148 Verdict: SUSPICIOUS / ATTACKER [pfSense: ĐÃ CHẶN trong SOC_BLOCKLIST]",
        ), patch("core.controller.tool_block_firewall_ip") as mock_block, patch(
            "core.controller.save_persistent_state"
        ), patch(
            "core.case_manager.save_persistent_state"
        ):
            replayed = replay_case_alerts(case_id)

        self.assertGreaterEqual(replayed, 1)
        mock_block.assert_not_called()
        self.assertIn("SOC_BLOCKLIST", captured_prompts[0])
        self.assertIn("TUYET DOI KHONG ket luan FALSE POSITIVE", captured_prompts[0])
        self.assertIn("6 cổng đích khác nhau", captured_prompts[0])
        self.assertEqual(STATE["cases"][0]["verdict"], "TRUE POSITIVE")
        self.assertEqual(STATE["cases"][0]["mitre_tags"], ["T1046 - Network Service Discovery"])


class TestStep4FeatureGrowthAndCrossCheck(unittest.TestCase):
    def setUp(self):
        reset_safety_rate_limits()
        reset_feature_tracker()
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
        STATE["pfsense_block_details"] = {}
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

    def _make_net_alert(self, src_ip: str, dst_ip: str, dport: int, sport: int = 54000) -> dict:
        return {
            "source": "pfSense / Suricata Syslog",
            "rule_id": "100101",
            "level": 7,
            "title": f"pfSense firewall blocked traffic from {src_ip} to {dst_ip}.",
            "src_ip": src_ip,
            "dest_ip": dst_ip,
            "victim_ip": "192.168.214.10",
            "full_log": (
                f"Dec 10 18:12:46 filterlog[40154]: 1,10,,1000000103,em0,match,block,in,4,0x0,,47,3658,0,none,6,"
                f"tcp,44,{src_ip},{dst_ip},{sport},{dport},0,S,3410789145,,1024,,mss"
            ),
        }

    def test_ultra_slow_scan_triggers_bounded_reanalysis_and_replaces_stale_mitre(self):
        llm_calls = []

        def fake_ollama(messages, tools=None):
            llm_calls.append(messages)
            if len(llm_calls) == 1:
                # Run #1 only saw 1 port and misattributed T1021
                return {
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(
                            {
                                "verdict": "TRUE POSITIVE",
                                "mitre": ["T1021"],
                                "threat_intelligence": "External WAN IP",
                                "reasoning": "Ket noi toi cong 21.",
                            }
                        ),
                    }
                }
            return {
                "message": {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "verdict": "TRUE POSITIVE",
                            "mitre": ["T1046"],
                            "threat_intelligence": "External WAN IP",
                            "reasoning": "Nhieu cong dich khac nhau bi tham do bang TCP SYN.",
                        }
                    ),
                }
            }

        with patch("core.controller.call_ollama", side_effect=fake_ollama), patch(
            "core.controller.tool_check_ip_reputation",
            return_value="[TI Public IP] 192.168.63.148 Verdict: SUSPICIOUS / ATTACKER",
        ), patch(
            "core.controller.tool_block_firewall_ip",
            return_value="Thành công: Đã thêm IP 192.168.63.148 vào SOC_BLOCKLIST",
        ), patch("core.controller.save_persistent_state"), patch("core.case_manager.save_persistent_state"):
            # Alert 1 (port 21) -> Run #1 sets stale T1021
            run_agent_loop(self._make_net_alert("192.168.63.148", "192.168.63.134", 21, 54001))
            self.assertEqual(len(llm_calls), 1)
            case_obj = STATE["cases"][0]
            self.assertEqual(case_obj["mitre_tags"], ["T1021 - Remote Services"])
            self.assertEqual(case_obj["last_slm_features"]["unique_dest_ports_count"], 1)
            self.assertEqual(case_obj["feature_reanalysis_count"], 0)

            # Ports 22, 23, 25 (< 5) -> no re-analysis
            for idx, p in enumerate([22, 23, 25], start=2):
                run_agent_loop(self._make_net_alert("192.168.63.148", "192.168.63.134", p, 54000 + idx))
            self.assertEqual(len(llm_calls), 1)

            # Port 80 (5th distinct port >= floor 5 and >= 1 * 5.0) -> triggers Run #2 with reset_mitre_tags=True
            run_agent_loop(self._make_net_alert("192.168.63.148", "192.168.63.134", 80, 54005))
            self.assertEqual(len(llm_calls), 2)
            self.assertEqual(case_obj["feature_reanalysis_count"], 1)
            self.assertEqual(case_obj["mitre_tags"], ["T1046 - Network Service Discovery"])
            self.assertEqual(case_obj["seen_mitre_ids"], ["T1046"])
            self.assertNotIn("T1021", case_obj["seen_mitre_ids"])
            self.assertEqual(case_obj["last_slm_features"]["unique_dest_ports_count"], 5)

            # Ports 6..15 (< 5 * 5 = 25) -> must NOT trigger extra re-analyses
            for p in range(100, 110):
                run_agent_loop(self._make_net_alert("192.168.63.148", "192.168.63.134", p, 55000 + p))
            self.assertEqual(len(llm_calls), 2)

            # Reach 25 ports -> 2nd re-analysis (cap SOC_MAX_FEATURE_REANALYSES=2), then capped forever
            for p in range(200, 210):
                run_agent_loop(self._make_net_alert("192.168.63.148", "192.168.63.134", p, 56000 + p))
            self.assertEqual(len(llm_calls), 3)
            self.assertEqual(case_obj["feature_reanalysis_count"], 2)

            # Exceeding cap (e.g., 125+ ports) with SOC_MAX_FEATURE_REANALYSES=2 must NOT trigger 4th call
            for p in range(300, 405):
                run_agent_loop(self._make_net_alert("192.168.63.148", "192.168.63.134", p, 57000 + p))
            self.assertEqual(len(llm_calls), 3)

    def test_concurrent_ingest_while_analyzing_increments_reanalysis_count_once(self):
        r1 = ingest_alert_into_case(self._make_net_alert("192.168.63.150", "192.168.63.134", 21, 51001), now_ts=1700500000.0)
        case_obj = r1["case"]
        case_obj["is_analyzing"] = True
        case_obj["analyzing_since_ts"] = 1700500000.0

        # Alerts 2..10 arrive while Run #1 is still analyzing
        for idx, p in enumerate([22, 23, 25, 80, 110, 139, 443, 445, 3389], start=2):
            res = ingest_alert_into_case(
                self._make_net_alert("192.168.63.150", "192.168.63.134", p, 51000 + idx),
                now_ts=1700500000.0 + idx,
            )
            self.assertFalse(res["should_call_slm"])

        self.assertTrue(case_obj.get("pending_mitre_refresh"))
        self.assertEqual(case_obj["feature_reanalysis_count"], 1)
        self.assertIn("Biến động", case_obj.get("pending_slm_reason", ""))

    def test_crosscheck_discrepancy_reasks_ai_without_naming_target_mitre_and_updates_cleanly(self):
        for idx, p in enumerate([21, 22, 23, 25, 80], start=1):
            record_network_event(
                "192.168.63.151",
                dest_ip="192.168.63.134",
                src_port=52000 + idx,
                dest_port=p,
                proto="tcp",
                tcp_flags="S",
                rule_id="100101",
            )

        captured_retry_prompts = []
        call_count = {"n": 0}

        def fake_ollama(messages, tools=None):
            call_count["n"] += 1
            if call_count["n"] == 1:
                return {
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(
                            {
                                "verdict": "TRUE POSITIVE",
                                "mitre": ["T1021"],
                                "threat_intelligence": "WAN attacker",
                                "reasoning": "Co ket noi mang.",
                            }
                        ),
                    }
                }
            captured_retry_prompts.append(messages[-1]["content"])
            return {
                "message": {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "verdict": "TRUE POSITIVE",
                            "mitre": ["T1046"],
                            "threat_intelligence": "WAN attacker",
                            "reasoning": "Doi chieu lai du lieu 5 cong dich TCP SYN.",
                        }
                    ),
                }
            }

        with patch("core.controller.call_ollama", side_effect=fake_ollama), patch(
            "core.controller.tool_check_ip_reputation",
            return_value="[TI Public IP] 192.168.63.151 Verdict: SUSPICIOUS / ATTACKER",
        ), patch(
            "core.controller.tool_block_firewall_ip",
            return_value="Thành công: Đã thêm IP 192.168.63.151 vào SOC_BLOCKLIST",
        ), patch("core.controller.save_persistent_state"), patch("core.case_manager.save_persistent_state"):
            run_agent_loop(self._make_net_alert("192.168.63.151", "192.168.63.134", 21, 52001))

        self.assertEqual(call_count["n"], 2)
        self.assertEqual(len(captured_retry_prompts), 1)
        self.assertIn("mâu thuẫn", captured_retry_prompts[0])
        self.assertNotIn("T1046", captured_retry_prompts[0])
        case_obj = STATE["cases"][0]
        self.assertEqual(case_obj["mitre_tags"], ["T1046 - Network Service Discovery"])
        self.assertNotIn("feature_crosscheck_warning", case_obj)

    def test_crosscheck_never_overwrites_stubborn_ai_label_and_records_warning(self):
        for idx, p in enumerate([21, 22, 23, 25, 80, 443], start=1):
            record_network_event(
                "192.168.63.152",
                dest_ip="192.168.63.134",
                src_port=53000 + idx,
                dest_port=p,
                proto="tcp",
                tcp_flags="S",
                rule_id="100101",
            )

        call_count = {"n": 0}

        def stubborn_ollama(messages, tools=None):
            call_count["n"] += 1
            return {
                "message": {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "verdict": "TRUE POSITIVE",
                            "mitre": ["T1021"],
                            "threat_intelligence": "WAN attacker",
                            "reasoning": "Van giu nhan T1021.",
                        }
                    ),
                }
            }

        with patch("core.controller.call_ollama", side_effect=stubborn_ollama), patch(
            "core.controller.tool_check_ip_reputation",
            return_value="[TI Public IP] 192.168.63.152 Verdict: SUSPICIOUS / ATTACKER",
        ), patch(
            "core.controller.tool_block_firewall_ip",
            return_value="Thành công: Đã thêm IP 192.168.63.152 vào SOC_BLOCKLIST",
        ), patch("core.controller.save_persistent_state"), patch("core.case_manager.save_persistent_state"):
            run_agent_loop(self._make_net_alert("192.168.63.152", "192.168.63.134", 21, 53001))

        self.assertEqual(call_count["n"], 2)
        case_obj = STATE["cases"][0]
        self.assertEqual(case_obj["mitre_tags"], ["T1021 - Remote Services"])
        self.assertIn("mâu thuẫn", case_obj.get("feature_crosscheck_warning", ""))
        self.assertTrue(
            any(ev.get("type") == "WARNING" and "mâu thuẫn" in ev.get("message", "") for ev in STATE["reasoning_stream"])
        )


class TestStep5MicroCoalesce(unittest.TestCase):
    def setUp(self):
        reset_safety_rate_limits()
        reset_feature_tracker()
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
        STATE["pfsense_block_details"] = {}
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

    def _make_100101_syn(self, src_ip: str, dst_ip: str, dport: int, sport: int = 55000) -> dict:
        return {
            "source": "pfSense / Suricata Syslog",
            "rule_id": "100101",
            "level": 7,
            "title": f"pfSense firewall blocked traffic from {src_ip} to {dst_ip}.",
            "src_ip": src_ip,
            "dest_ip": dst_ip,
            "victim_ip": "192.168.214.10",
            "full_log": (
                f"Dec 10 18:12:46 filterlog[40154]: 1,10,,1000000103,em0,match,block,in,4,0x0,,47,3658,0,none,6,"
                f"tcp,44,{src_ip},{dst_ip},{sport},{dport},0,S,3410789145,,1024,,mss"
            ),
        }

    def test_nmap_50ms_scan_delay_coalesces_early_with_single_slm_call_and_no_delay_on_suricata_or_fim(self):
        captured_prompts = []

        def fake_ollama(messages, tools=None):
            captured_prompts.append(messages[1]["content"])
            return {
                "message": {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "verdict": "TRUE POSITIVE",
                            "mitre": ["T1046"],
                            "threat_intelligence": "External WAN attacker",
                            "reasoning": "Nhieu cong dich bi tham do trong cung burst.",
                        }
                    ),
                }
            }

        feeder_done = threading.Event()

        def background_nmap_feeder():
            # Wait briefly until Case 1 enters coalescing
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                if STATE["cases"] and STATE["cases"][0].get("is_coalescing"):
                    break
                time.sleep(0.01)

            for idx, port in enumerate([22, 23, 25, 80, 110, 139, 443, 445], start=1):
                time.sleep(0.03)
                record_network_event(
                    "192.168.63.160",
                    dest_ip="192.168.63.134",
                    src_port=56000 + idx,
                    dest_port=port,
                    proto="tcp",
                    tcp_flags="S",
                    rule_id="100101",
                )
                if idx in (2, 5):
                    ingest_alert_into_case(
                        self._make_100101_syn("192.168.63.160", "192.168.63.134", port, 56000 + idx)
                    )
            feeder_done.set()

        feeder = threading.Thread(target=background_nmap_feeder, daemon=True)
        feeder.start()

        with patch.dict(
            os.environ,
            {
                "SOC_COALESCE_ENABLED": "true",
                "SOC_COALESCE_TIMEOUT_SECONDS": "2.5",
                "SOC_COALESCE_POLL_SECONDS": "0.05",
                "SOC_COALESCE_EARLY_EXIT_PORTS": "5",
            },
        ), patch("core.controller.call_ollama", side_effect=fake_ollama), patch(
            "core.controller.tool_check_ip_reputation",
            return_value="[TI Public IP] 192.168.63.160 Verdict: SUSPICIOUS / ATTACKER",
        ), patch(
            "core.controller.tool_block_firewall_ip",
            return_value="Thành công: Đã thêm IP 192.168.63.160 vào SOC_BLOCKLIST",
        ), patch("core.controller.save_persistent_state"), patch("core.case_manager.save_persistent_state"):
            t0 = time.monotonic()
            run_agent_loop(self._make_100101_syn("192.168.63.160", "192.168.63.134", 21, 56000))
            elapsed = time.monotonic() - t0

        feeder.join(timeout=2.0)
        self.assertLess(elapsed, 1.5, "Micro-coalesce must exit early once threshold ports arrive")
        self.assertEqual(len(STATE["cases"]), 1)
        case_obj = STATE["cases"][0]
        self.assertFalse(case_obj.get("is_coalescing"))
        self.assertEqual(case_obj["slm_calls"], 1)
        self.assertEqual(case_obj["feature_reanalysis_count"], 0)
        self.assertGreaterEqual(case_obj["features"]["unique_dest_ports_count"], 5)
        self.assertEqual(case_obj["mitre_tags"], ["T1046 - Network Service Discovery"])
        self.assertEqual(len(captured_prompts), 1)
        self.assertIn("cổng đích khác nhau", captured_prompts[0])

        # Unrelated Suricata 100200 and Endpoint FIM alerts MUST NOT be delayed by coalesce
        with patch.dict(
            os.environ,
            {"SOC_COALESCE_ENABLED": "true", "SOC_COALESCE_TIMEOUT_SECONDS": "2.5"},
        ), patch("core.controller.call_ollama", side_effect=fake_ollama), patch(
            "core.controller.tool_check_ip_reputation",
            return_value="[TI Public IP] 192.168.63.161 Verdict: CLEAN",
        ), patch(
            "core.controller.tool_block_firewall_ip",
            return_value="Thành công: Đã thêm IP 192.168.63.161 vào SOC_BLOCKLIST",
        ), patch("core.controller.tool_check_file_hash", return_value="[TI Hash] 404 Not Found. Verdict: UNKNOWN"), patch(
            "core.controller.validate_target_agent", return_value=(False, "test")
        ), patch("core.controller.save_persistent_state"), patch("core.case_manager.save_persistent_state"):
            t_suri = time.monotonic()
            run_agent_loop(
                {
                    "source": "pfSense / Suricata Syslog",
                    "rule_id": "100200",
                    "level": 7,
                    "title": "Suricata NIDS: ET POLICY Test",
                    "src_ip": "192.168.63.161",
                    "dest_ip": "192.168.214.10",
                    "victim_ip": "192.168.214.10",
                }
            )
            self.assertLess(time.monotonic() - t_suri, 0.25)

            t_fim = time.monotonic()
            run_agent_loop(
                {
                    "source": "Wazuh FIM (syscheck)",
                    "rule_id": "554",
                    "level": 5,
                    "title": "File added.",
                    "agent": "victim-linux-server",
                    "agent_id": "002",
                    "src_ip": "unknown",
                    "agent_ip": "192.168.214.10",
                    "victim_ip": "192.168.214.10",
                    "file_path": "/tmp/check.bin",
                    "event_type": "added",
                    "primary_hash": "a" * 64,
                }
            )
            self.assertLess(time.monotonic() - t_fim, 0.25)

    def test_coalesce_disabled_via_env_skips_wait_immediately(self):
        def fake_ollama(messages, tools=None):
            return {
                "message": {
                    "role": "assistant",
                    "content": json.dumps(
                        {"verdict": "SUSPICIOUS", "mitre": [], "reasoning": "Single SYN packet."}
                    ),
                }
            }

        with patch.dict(
            os.environ,
            {"SOC_COALESCE_ENABLED": "false", "SOC_COALESCE_TIMEOUT_SECONDS": "2.5"},
        ), patch("core.controller.call_ollama", side_effect=fake_ollama), patch(
            "core.controller.tool_check_ip_reputation",
            return_value="[TI Public IP] 192.168.63.162 Verdict: UNKNOWN",
        ), patch("core.controller.tool_block_firewall_ip"), patch(
            "core.controller.save_persistent_state"
        ), patch("core.case_manager.save_persistent_state"):
            t0 = time.monotonic()
            run_agent_loop(self._make_100101_syn("192.168.63.162", "192.168.63.134", 21, 57000))
            elapsed = time.monotonic() - t0

        self.assertLess(elapsed, 0.2)
        self.assertEqual(STATE["cases"][0]["slm_calls"], 1)

    def test_coalesce_exception_is_caught_safely_and_clears_flag(self):
        def fake_ollama(messages, tools=None):
            return {
                "message": {
                    "role": "assistant",
                    "content": json.dumps(
                        {"verdict": "SUSPICIOUS", "mitre": [], "reasoning": "Recovered safely."}
                    ),
                }
            }

        with patch.dict(
            os.environ,
            {"SOC_COALESCE_ENABLED": "true", "SOC_COALESCE_TIMEOUT_SECONDS": "1.0"},
        ), patch("core.controller.extract_network_packet_info", side_effect=RuntimeError("boom")), patch(
            "core.controller.call_ollama", side_effect=fake_ollama
        ), patch(
            "core.controller.tool_check_ip_reputation",
            return_value="[TI Public IP] 192.168.63.163 Verdict: UNKNOWN",
        ), patch("core.controller.tool_block_firewall_ip"), patch(
            "core.controller.save_persistent_state"
        ), patch("core.case_manager.save_persistent_state"):
            run_agent_loop(self._make_100101_syn("192.168.63.163", "192.168.63.134", 22, 58000))

        case_obj = STATE["cases"][0]
        self.assertFalse(case_obj.get("is_coalescing"))
        self.assertEqual(case_obj["slm_calls"], 1)
        self.assertTrue(
            any(ev.get("type") == "WARNING" and "micro-coalesce" in ev.get("message", "") for ev in STATE["reasoning_stream"])
        )

    def test_single_port_10_packets_with_coalesce_enabled_keeps_count_1_and_no_t1046(self):
        seen_ids = deque(maxlen=500)
        captured_first_payload = []

        def make_raw(idx: int) -> dict:
            return {
                "id": f"single-port-{idx}",
                "rule": {
                    "id": "100101",
                    "level": 7,
                    "description": "pfSense firewall blocked traffic from 192.168.63.164 to 192.168.63.134.",
                    "groups": ["firewall", "pfsense", "firewall_block"],
                },
                "agent": {"id": "000", "name": "wazuh-manager", "ip": "unknown"},
                "data": {"srcip": "192.168.63.164", "dstip": "192.168.63.134"},
                "full_log": (
                    f"Dec 10 18:12:46 filterlog[40154]: 1,10,,1000000103,em0,match,block,in,4,0x0,,47,3658,0,none,6,"
                    f"tcp,44,192.168.63.164,192.168.63.134,{59000 + idx},22,0,S,3410789145,,1024,,mss"
                ),
            }

        with patch("watchers.tailers.threading.Thread") as mock_thread:
            for i in range(10):
                process_alert_event(make_raw(i), is_historical=False, seen_ids=seen_ids)
            self.assertEqual(mock_thread.call_count, 1)
            captured_first_payload.append(mock_thread.call_args.kwargs["args"][0])

        def fake_ollama(messages, tools=None):
            return {
                "message": {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "verdict": "SUSPICIOUS",
                            "mitre": [],
                            "threat_intelligence": "IP co hoat dong lap lai toi cong 22",
                            "reasoning": "10 goi TCP SYN chi cham duy nhat cong 22.",
                        }
                    ),
                }
            }

        with patch.dict(
            os.environ,
            {
                "SOC_COALESCE_ENABLED": "true",
                "SOC_COALESCE_TIMEOUT_SECONDS": "0.3",
                "SOC_COALESCE_POLL_SECONDS": "0.1",
                "SOC_COALESCE_EARLY_EXIT_PORTS": "5",
            },
        ), patch("core.controller.call_ollama", side_effect=fake_ollama), patch(
            "core.controller.tool_check_ip_reputation",
            return_value="[TI Public IP] 192.168.63.164 Verdict: UNKNOWN",
        ), patch("core.controller.tool_block_firewall_ip"), patch(
            "core.controller.save_persistent_state"
        ), patch("core.case_manager.save_persistent_state"):
            run_agent_loop(captured_first_payload[0])

        case_obj = STATE["cases"][0]
        self.assertEqual(case_obj["features"]["unique_dest_ports_count"], 1)
        self.assertEqual(case_obj["features"]["unique_dest_ports"], [22])
        self.assertEqual(case_obj["features"]["alert_count"], 10)
        self.assertEqual(case_obj["mitre_tags"], [])
        self.assertEqual(case_obj["slm_calls"], 1)

    def test_crosscheck_flags_unknown_kb_id_like_t1594_and_surfaces_session_kb_lookups(self):
        for idx, p in enumerate([21, 22, 23, 25, 80], start=1):
            record_network_event(
                "192.168.63.165",
                dest_ip="192.168.63.134",
                src_port=59500 + idx,
                dest_port=p,
                proto="tcp",
                tcp_flags="S",
                rule_id="100101",
            )

        captured_retry_prompts = []
        call_count = {"n": 0}

        def fake_ollama(messages, tools=None):
            call_count["n"] += 1
            if call_count["n"] == 1:
                return {
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {"function": {"name": "tool_lookup_mitre_attack", "arguments": {"technique_id_or_keyword": "port scan"}}},
                            {"function": {"name": "tool_lookup_mitre_attack", "arguments": {"technique_id_or_keyword": "T1594"}}},
                        ],
                    }
                }
            if call_count["n"] == 2:
                return {
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(
                            {
                                "verdict": "TRUE POSITIVE",
                                "mitre": ["T1594"],
                                "threat_intelligence": "WAN attacker",
                                "reasoning": "Quet nhieu cong.",
                            }
                        ),
                    }
                }
            captured_retry_prompts.append(messages[-1]["content"])
            return {
                "message": {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "verdict": "TRUE POSITIVE",
                            "mitre": ["T1046"],
                            "threat_intelligence": "WAN attacker",
                            "reasoning": "Chinh xac hoa ma hop le tu KB trong phien.",
                        }
                    ),
                }
            }

        with patch.dict(os.environ, {"SOC_COALESCE_ENABLED": "false"}), patch(
            "core.controller.call_ollama", side_effect=fake_ollama
        ), patch(
            "core.controller.tool_check_ip_reputation",
            return_value="[TI Public IP] 192.168.63.165 Verdict: SUSPICIOUS / ATTACKER",
        ), patch(
            "core.controller.tool_block_firewall_ip",
            return_value="Thành công: Đã thêm IP 192.168.63.165 vào SOC_BLOCKLIST",
        ), patch("core.controller.save_persistent_state"), patch("core.case_manager.save_persistent_state"):
            run_agent_loop(
                {
                    "source": "pfSense / Suricata Syslog",
                    "rule_id": "100101",
                    "level": 7,
                    "title": "pfSense firewall blocked traffic from 192.168.63.165 to 192.168.63.134.",
                    "src_ip": "192.168.63.165",
                    "dest_ip": "192.168.63.134",
                    "victim_ip": "192.168.63.134",
                    "full_log": (
                        "Dec 10 18:12:46 filterlog[40154]: 1,10,,1000000103,em0,match,block,in,4,0x0,,47,3658,0,none,6,"
                        "tcp,44,192.168.63.165,192.168.63.134,59501,21,0,S,3410789145,,1024,,mss"
                    ),
                }
            )

        self.assertEqual(call_count["n"], 3)
        self.assertEqual(len(captured_retry_prompts), 1)
        self.assertIn("T1594", captured_retry_prompts[0])
        self.assertIn("không tồn tại trong cơ sở tri thức MITRE ATT&CK KB", captured_retry_prompts[0])
        self.assertIn("[MITRE ATT&CK] [T1046 - Network Service Discovery]", captured_retry_prompts[0])
        case_obj = STATE["cases"][0]
        self.assertEqual(case_obj["mitre_tags"], ["T1046 - Network Service Discovery"])
        self.assertNotIn("T1594", case_obj.get("seen_mitre_ids", []))
        self.assertNotIn("feature_crosscheck_warning", case_obj)

    def test_llm_num_predict_defaults_to_4096_and_reads_env(self):
        from core import llm

        self.assertEqual(llm._get_ollama_num_predict(), 4096)
        captured_payload = {}

        class _FakeResp:
            def raise_for_status(self):
                return None

            def json(self):
                return {"message": {"content": "{}"}}

        def fake_post(url, json=None, timeout=None):
            captured_payload.update(json or {})
            return _FakeResp()

        with patch.dict(os.environ, {"OLLAMA_NUM_PREDICT": "3072"}), patch("core.llm.requests.post", side_effect=fake_post):
            llm.call_ollama([{"role": "user", "content": "hi"}])

        self.assertEqual(captured_payload["options"]["num_predict"], 3072)


if __name__ == "__main__":
    unittest.main()
