import ast
import os
import sys
import unittest

AGENT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "agent"))
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

from core.finding_engine import (
    derive_finding_key,
    dequeue_next_pending_finding,
    ensure_case_findings,
    get_case_alert_projection_cap,
    get_case_replay_max_findings,
    get_max_alerts_per_finding,
    get_max_findings_per_case,
    get_pending_finding_queue_max,
    ingest_alert_into_findings,
    record_finding_analysis,
    select_findings_for_replay,
)

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
EMPTY_MD5 = "d41d8cd98f00b204e9800998ecf8427e"


class TestFindingEngine(unittest.TestCase):
    def test_module_purity_has_no_state_threading_or_io_imports(self):
        with open(os.path.join(AGENT_DIR, "core", "finding_engine.py"), encoding="utf-8") as f:
            tree = ast.parse(f.read())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        for forbidden in ("web.state", "threading", "fastapi", "tools.wazuh_tools", "tools.firewall_tools"):
            self.assertNotIn(forbidden, imported)

    def test_env_getters_defaults_and_overrides(self):
        self.assertEqual(get_max_findings_per_case(), 50)
        self.assertEqual(get_max_alerts_per_finding(), 50)
        self.assertEqual(get_pending_finding_queue_max(), 5)
        self.assertEqual(get_case_replay_max_findings(), 5)
        self.assertEqual(get_case_alert_projection_cap(), 200)

        prev = os.environ.get("SOC_MAX_FINDINGS_PER_CASE")
        try:
            os.environ["SOC_MAX_FINDINGS_PER_CASE"] = "12"
            self.assertEqual(get_max_findings_per_case(), 12)
        finally:
            if prev is None:
                os.environ.pop("SOC_MAX_FINDINGS_PER_CASE", None)
            else:
                os.environ["SOC_MAX_FINDINGS_PER_CASE"] = prev

    def test_derive_finding_key_network_and_endpoint_cach2(self):
        self.assertEqual(derive_finding_key("NETWORK", {"rule_id": "100101", "title": "pfSense"})[0], "NET_FW:100101")
        k_sqli, _, _ = derive_finding_key(
            "NETWORK",
            {"rule_id": "100200", "title": "Suricata NIDS: ET WEB_SERVER SQLi (1.2.3.4 -> 5.6.7.8)"},
        )
        self.assertEqual(k_sqli, "NET_IDS:suricata nids: et web_server sqli")
        k_sys, _, _ = derive_finding_key(
            "ENDPOINT",
            {"rule_id": "92203", "file_path": '"C:\\Users\\Victim2\\Downloads\\nc.exe"', "process_name": "powershell.exe"},
        )
        k_fim, _, _ = derive_finding_key(
            "ENDPOINT",
            {"rule_id": "554", "file_path": "c:/users/victim2/downloads/nc.exe", "primary_hash": "a" * 64},
        )
        self.assertEqual(k_sys, "EP_FILE:c:/users/victim2/downloads/nc.exe")
        self.assertEqual(k_sys, k_fim)
        k_proc, _, _ = derive_finding_key(
            "ENDPOINT",
            {"rule_id": "92057", "process_name": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"},
        )
        self.assertEqual(k_proc, "EP_PROC:powershell.exe:92057")

    def test_derive_finding_key_sysmon_targetfilename_and_empty_hash_guard(self):
        k_tf, _, kind_tf = derive_finding_key(
            "ENDPOINT",
            {
                "rule_id": "92201",
                "full_log": r"Windows Sysmon/EventChannel: Image=C:\Windows\powershell.exe | TargetFilename=C:\Windows\Temp\test.ps1 | User=SYSTEM",
            },
        )
        self.assertEqual(k_tf, "EP_FILE:c:/windows/temp/test.ps1")
        self.assertEqual(kind_tf, "EP_FILE")

        k_empty, _, kind_empty = derive_finding_key(
            "ENDPOINT",
            {"rule_id": "554", "primary_hash": EMPTY_SHA256},
        )
        self.assertEqual(k_empty, "EP_RULE:554")
        self.assertEqual(kind_empty, "EP_RULE")

        k_hash, _, kind_hash = derive_finding_key(
            "ENDPOINT",
            {"rule_id": "554", "primary_hash": "d" * 64},
        )
        self.assertEqual(k_hash, f"EP_HASH:{'d' * 64}")
        self.assertEqual(kind_hash, "EP_HASH")

    def test_flood_isolation_fair_projection_and_coalesce_priority_queue(self):
        case = {
            "id": "CASE-0085",
            "domain": "NETWORK",
            "src_ip": "192.168.63.148",
            "status": "OPEN",
            "verdict": "UNKNOWN",
            "verdict_history": [],
            "alert_count": 0,
            "slm_calls": 0,
            "incident_alerts": [],
            "is_analyzing": True,
            "is_coalescing": True,
        }
        r0 = ingest_alert_into_findings(
            case,
            {"alert_id": "CASE-0085-A0001", "rule_id": "100101", "level": 7, "title": "pfSense", "dest_port": 22},
            100.0,
            is_new_case=True,
        )
        self.assertEqual(len(case["findings"]), 1)
        self.assertFalse(r0["queued"])
        for i in range(250):
            res_fw = ingest_alert_into_findings(
                case,
                {"alert_id": f"CASE-0085-A{i+2:04d}", "rule_id": "100101", "level": 7, "title": "pfSense", "dest_port": 100 + i},
                101.0 + i * 0.01,
            )
        # Same Finding under is_coalescing skips duplicate queue while distinct 100200 enqueues
        self.assertFalse(res_fw["queued"])
        res_sqli = ingest_alert_into_findings(
            case,
            {"alert_id": "CASE-0085-A0252", "rule_id": "100200", "level": 12, "title": "Suricata NIDS: ET EXPLOIT SQLi", "mitre": ["T1190"]},
            105.0,
        )
        self.assertTrue(res_sqli["queued"])
        self.assertEqual(len(case["incident_alerts"]), 200)
        self.assertIn("CASE-0085-A0252", {a["alert_id"] for a in case["incident_alerts"]})
        self.assertEqual(len(case["findings"][0]["alerts"]), 50)
        nxt = dequeue_next_pending_finding(case)
        self.assertEqual(nxt["finding_id"], res_sqli["finding"]["id"])
        self.assertIsNone(dequeue_next_pending_finding(case))

    def test_live_features_src_ip_scoped_only_to_net_fw_100101(self):
        seen_src_ips = []

        def fake_features(view, src_ip=None, now_ts=None):
            seen_src_ips.append((view.get("finding_key"), src_ip))
            return {"domain": view.get("domain", "NETWORK"), "alert_count": len(view.get("incident_alerts") or [])}

        case = {
            "id": "CASE-0086",
            "domain": "NETWORK",
            "src_ip": "10.0.0.99",
            "status": "OPEN",
            "verdict": "UNKNOWN",
            "verdict_history": [],
            "alert_count": 0,
            "slm_calls": 0,
            "incident_alerts": [],
        }
        ingest_alert_into_findings(
            case,
            {"alert_id": "A1", "rule_id": "100101", "level": 7, "title": "pfSense"},
            100.0,
            is_new_case=True,
            live_features_fn=fake_features,
        )
        ingest_alert_into_findings(
            case,
            {"alert_id": "A2", "rule_id": "100200", "level": 10, "title": "Suricata NIDS: ET SCAN Nikto"},
            102.0,
            live_features_fn=fake_features,
        )
        fw_calls = [ip for fk, ip in seen_src_ips if fk == "NET_FW:100101"]
        ids_calls = [ip for fk, ip in seen_src_ips if fk and fk.startswith("NET_IDS:")]
        self.assertTrue(all(ip == "10.0.0.99" for ip in fw_calls))
        self.assertTrue(all(not ip for ip in ids_calls))

    def test_empty_file_decision_4a_suppresses_slm_and_queue_until_execution_or_hash(self):
        case = {
            "id": "CASE-0087",
            "domain": "ENDPOINT",
            "agent_id": "002",
            "status": "OPEN",
            "verdict": "UNKNOWN",
            "verdict_history": [],
            "alert_count": 0,
            "slm_calls": 0,
            "incident_alerts": [],
        }
        # 1. Brand-new Case opened by a 0-byte FIM alert still runs initial Run #1
        res_open = ingest_alert_into_findings(
            case,
            {"alert_id": "A1", "rule_id": "554", "level": 5, "file_path": "/tmp/empty.txt", "primary_hash": EMPTY_SHA256},
            100.0,
            is_new_case=True,
        )
        self.assertTrue(res_open["should_call_slm"])
        self.assertFalse(res_open["queued"])
        self.assertEqual(len(case["findings"]), 1)
        self.assertEqual(case["findings"][0]["finding_key"], "EP_FILE:/tmp/empty.txt")
        record_finding_analysis(case, res_open["finding_id"], {"verdict": "UNKNOWN", "summary_text": "0-byte open"}, now_ts=101.0)

        # 2. Subsequent 0-byte FIM drop on an existing Case isolates Finding with should_call_slm=False and queued=False
        res_empty_b = ingest_alert_into_findings(
            case,
            {"alert_id": "A2", "rule_id": "554", "level": 5, "file_path": "/tmp/empty_b.txt", "primary_hash": EMPTY_MD5},
            102.0,
            is_new_case=False,
        )
        self.assertFalse(res_empty_b["should_call_slm"])
        self.assertFalse(res_empty_b["queued"])
        self.assertEqual(len(case["findings"]), 2)
        self.assertEqual(case["findings"][1]["finding_key"], "EP_FILE:/tmp/empty_b.txt")

        # Subsequent execution on /tmp/empty_b.txt unlocks SLM
        res_exec = ingest_alert_into_findings(
            case,
            {"alert_id": "A3", "rule_id": "92203", "level": 9, "file_path": "/tmp/empty_b.txt", "process_name": "bash"},
            105.0,
        )
        self.assertTrue(res_exec["should_call_slm"])

    def test_finding_cap_evicts_fp_before_tp_and_queue_priority_orders_redrop_first(self):
        prev_max_f = os.environ.get("SOC_MAX_FINDINGS_PER_CASE")
        prev_max_q = os.environ.get("SOC_PENDING_FINDING_QUEUE_MAX")
        try:
            os.environ["SOC_MAX_FINDINGS_PER_CASE"] = "3"
            os.environ["SOC_PENDING_FINDING_QUEUE_MAX"] = "2"
            case = {
                "id": "CASE-0088",
                "domain": "ENDPOINT",
                "agent_id": "002",
                "status": "OPEN",
                "verdict": "UNKNOWN",
                "verdict_history": [],
                "alert_count": 0,
                "slm_calls": 0,
                "incident_alerts": [],
            }
            f1 = ingest_alert_into_findings(case, {"alert_id": "A1", "rule_id": "554", "level": 10, "file_path": "/tmp/tp.bin", "primary_hash": "1" * 64}, 100.0, is_new_case=True)["finding"]
            record_finding_analysis(case, f1["id"], {"verdict": "TRUE POSITIVE", "summary_text": "Malicious"}, now_ts=101.0)
            f2 = ingest_alert_into_findings(case, {"alert_id": "A2", "rule_id": "550", "level": 5, "file_path": "/tmp/fp.txt", "primary_hash": "2" * 64}, 102.0)["finding"]
            record_finding_analysis(case, f2["id"], {"verdict": "FALSE POSITIVE", "summary_text": "Clean"}, now_ts=103.0)
            f3 = ingest_alert_into_findings(case, {"alert_id": "A3", "rule_id": "550", "level": 6, "file_path": "/tmp/unk.txt", "primary_hash": "3" * 64}, 104.0)["finding"]
            # 4th finding triggers eviction -> f2 (FALSE POSITIVE) must be evicted, sparing f1 (TRUE POSITIVE)
            f4 = ingest_alert_into_findings(case, {"alert_id": "A4", "rule_id": "554", "level": 8, "file_path": "/tmp/new.bin", "primary_hash": "4" * 64}, 105.0)["finding"]
            record_finding_analysis(case, f4["id"], {"verdict": "UNKNOWN", "summary_text": "Pending"}, now_ts=106.0)
            remaining_ids = {f["id"] for f in case["findings"]}
            self.assertIn(f1["id"], remaining_ids)
            self.assertNotIn(f2["id"], remaining_ids)
            self.assertIn(f3["id"], remaining_ids)

            # Queue priority test with max_q=2
            case["is_analyzing"] = True
            ingest_alert_into_findings(case, {"alert_id": "A5", "rule_id": "554", "level": 5, "file_path": "/tmp/q1.bin", "primary_hash": "5" * 64}, 110.0)
            ingest_alert_into_findings(case, {"alert_id": "A6", "rule_id": "554", "level": 6, "file_path": "/tmp/q2.bin", "primary_hash": "6" * 64}, 111.0)
            r_redrop = ingest_alert_into_findings(
                case,
                {"alert_id": "A7", "rule_id": "554", "level": 9, "file_path": "/tmp/tp.bin", "primary_hash": "1" * 64},
                112.0,
                is_malicious_redrop=True,
            )
            self.assertTrue(r_redrop["queued"])
            head = dequeue_next_pending_finding(case)
            self.assertEqual(head["finding_id"], f1["id"])
        finally:
            if prev_max_f is None:
                os.environ.pop("SOC_MAX_FINDINGS_PER_CASE", None)
            else:
                os.environ["SOC_MAX_FINDINGS_PER_CASE"] = prev_max_f
            if prev_max_q is None:
                os.environ.pop("SOC_PENDING_FINDING_QUEUE_MAX", None)
            else:
                os.environ["SOC_PENDING_FINDING_QUEUE_MAX"] = prev_max_q

    def test_rollup_excludes_fp_mitre_and_backfill_is_idempotent(self):
        case = {
            "id": "CASE-0090",
            "domain": "ENDPOINT",
            "agent_id": "002",
            "status": "OPEN",
            "verdict": "UNKNOWN",
            "verdict_history": [],
            "alert_count": 0,
            "slm_calls": 0,
            "incident_alerts": [],
        }
        f_tp = ingest_alert_into_findings(
            case,
            {"alert_id": "A1", "rule_id": "554", "level": 5, "file_path": "/tmp/evil.bin", "primary_hash": "b" * 64, "title": "Added"},
            200.0,
            is_new_case=True,
        )["finding"]
        record_finding_analysis(
            case,
            f_tp["id"],
            {
                "verdict": "TRUE POSITIVE",
                "mitre_tags": ["T1204 - User Execution"],
                "ti_summary": "MALICIOUS",
                "summary_text": "- Phan quyet: TRUE POSITIVE\n- Nguyen nhan: evil.bin",
            },
            now_ts=201.0,
        )
        f_fp = ingest_alert_into_findings(
            case,
            {"alert_id": "A2", "rule_id": "550", "level": 5, "file_path": "/tmp/ls", "primary_hash": "c" * 64, "title": "Changed"},
            205.0,
        )["finding"]
        record_finding_analysis(
            case,
            f_fp["id"],
            {
                "verdict": "FALSE POSITIVE",
                "mitre_tags": ["T1565.001 - Stored Data Manipulation"],
                "ti_summary": "CLEAN",
                "summary_text": "- Phan quyet: FALSE POSITIVE\n- Nguyen nhan: system binary",
            },
            now_ts=206.0,
        )
        self.assertEqual(case["verdict"], "TRUE POSITIVE")
        self.assertEqual(case["seen_mitre_ids"], ["T1204"])
        self.assertIn("Tổng hợp các Finding trong Case (2 Findings):", case["summary"])
        legacy = {
            "id": "CASE-0085",
            "domain": "NETWORK",
            "src_ip": "192.168.63.148",
            "verdict": "TRUE POSITIVE",
            "mitre_tags": ["T1046 - Network Service Discovery"],
            "seen_mitre_ids": ["T1046"],
            "slm_calls": 1,
            "summary": "Legacy scan",
            "incident_alerts": [
                {"alert_id": "CASE-0085-A0001", "rule_id": "100101", "level": 7, "title": "pfSense", "captured_at_ts": 100.0},
                {"alert_id": "CASE-0085-A0002", "title": "Missing rule metadata", "captured_at_ts": 101.0},
            ],
        }
        ensure_case_findings(legacy)
        ids_1 = [f["id"] for f in legacy["findings"]]
        ensure_case_findings(legacy)
        self.assertEqual(ids_1, [f["id"] for f in legacy["findings"]])
        self.assertEqual(len(select_findings_for_replay(case)), 2)

    def test_select_findings_for_replay_picks_non_empty_hash_and_respects_finding_id(self):
        case = {
            "id": "CASE-0091",
            "domain": "ENDPOINT",
            "agent_id": "002",
            "status": "OPEN",
            "verdict": "UNKNOWN",
            "verdict_history": [],
            "alert_count": 0,
            "slm_calls": 0,
            "incident_alerts": [],
        }
        f1 = ingest_alert_into_findings(
            case,
            {"alert_id": "A1", "rule_id": "554", "level": 7, "file_path": "/tmp/a.exe", "primary_hash": "e" * 64},
            300.0,
            is_new_case=True,
        )["finding"]
        ingest_alert_into_findings(
            case,
            {"alert_id": "A2", "rule_id": "92203", "level": 7, "file_path": "/tmp/a.exe", "primary_hash": EMPTY_SHA256},
            301.0,
        )
        selected = select_findings_for_replay(case, finding_id=f1["id"])
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0]["finding_id"], f1["id"])
        self.assertEqual(selected[0]["alert"]["alert_id"], "A1")

    def test_record_analysis_single_verbatim_and_replay_resets_preserve_rule_mitre(self):
        case = {
            "id": "CASE-0092",
            "domain": "NETWORK",
            "src_ip": "192.168.63.148",
            "status": "OPEN",
            "verdict": "UNKNOWN",
            "verdict_history": [],
            "alert_count": 0,
            "slm_calls": 0,
            "incident_alerts": [],
        }
        f_fw = ingest_alert_into_findings(
            case,
            {"alert_id": "A1", "rule_id": "100101", "level": 7, "title": "pfSense", "mitre": ["T1046"]},
            100.0,
            is_new_case=True,
        )["finding"]
        record_finding_analysis(
            case,
            f_fw["id"],
            {
                "verdict": "TRUE POSITIVE",
                "mitre_tags": ["T1046 - Network Service Discovery", "T1595 - Active Scanning"],
                "ti_summary": "IP flagged",
                "summary_text": "Exact single-finding summary",
                "alert_id": "A1",
            },
            now_ts=101.0,
        )
        self.assertEqual(case["summary"], "Exact single-finding summary")
        self.assertEqual(f_fw["alerts"][0]["ai_verdict"], "TRUE POSITIVE")
        self.assertEqual(case["incident_alerts"][0]["ai_verdict"], "TRUE POSITIVE")

        f_ids = ingest_alert_into_findings(
            case,
            {"alert_id": "A2", "rule_id": "100200", "level": 12, "title": "Suricata NIDS: ET EXPLOIT SQLi", "mitre": ["T1190"]},
            102.0,
        )["finding"]
        record_finding_analysis(
            case,
            f_ids["id"],
            {
                "verdict": "TRUE POSITIVE",
                "mitre_tags": ["T1190 - Exploit Public-Facing Application", "T1059 - Command and Scripting Interpreter"],
                "summary_text": "SQLi exploit",
                "alert_id": "A2",
            },
            now_ts=103.0,
        )
        self.assertIn("T1059", case["seen_mitre_ids"])

        # Single-Finding Replay reset clears T1059 LLM tag but keeps rule-native T1190 and sibling f_fw T1046/T1595
        record_finding_analysis(
            case,
            f_ids["id"],
            {
                "verdict": "SUSPICIOUS",
                "mitre_tags": [],
                "summary_text": "Replayed SQLi",
                "reset_verdict_history": True,
                "reset_mitre_tags": True,
                "alert_id": "A2",
            },
            now_ts=104.0,
        )
        self.assertEqual(f_ids["verdict"], "SUSPICIOUS")
        self.assertEqual(f_ids["seen_mitre_ids"], ["T1190"])
        self.assertNotIn("T1059", case["seen_mitre_ids"])
        self.assertIn("T1046", case["seen_mitre_ids"])
        self.assertIn("T1595", case["seen_mitre_ids"])

        # Case-wide Replay turn 0 resets stale pre-replay state across Findings
        record_finding_analysis(
            case,
            f_ids["id"],
            {
                "verdict": "FALSE POSITIVE",
                "mitre_tags": [],
                "summary_text": "Benign test traffic",
                "reset_verdict_history": True,
                "reset_mitre_tags": True,
                "reset_case_replay": True,
                "alert_id": "A2",
            },
            now_ts=105.0,
        )
        self.assertEqual(case["verdict"], "FALSE POSITIVE")
        self.assertEqual(case["seen_mitre_ids"], [])
        self.assertEqual(len(case["analysis_history"]), 1)

    def test_feature_growth_triggers_reanalysis_and_external_slm_sync(self):
        case = {
            "id": "CASE-0093",
            "domain": "NETWORK",
            "src_ip": "10.1.2.3",
            "status": "OPEN",
            "verdict": "UNKNOWN",
            "verdict_history": [],
            "alert_count": 0,
            "slm_calls": 0,
            "incident_alerts": [],
        }
        ingest_alert_into_findings(
            case,
            {"alert_id": "A1", "rule_id": "100101", "level": 7, "title": "pfSense", "dest_port": 80},
            100.0,
            is_new_case=True,
        )
        # Simulate legacy external caller incrementing case["slm_calls"] directly
        case["slm_calls"] = 1
        case["verdict"] = "SUSPICIOUS"
        case["last_slm_features"] = {"unique_dest_ports_count": 1, "unique_dest_ips_count": 1, "alert_count": 1}

        for idx in range(5):
            res = ingest_alert_into_findings(
                case,
                {"alert_id": f"A{idx+2}", "rule_id": "100101", "level": 7, "title": "pfSense", "dest_port": 1000 + idx},
                101.0 + idx,
            )
        self.assertTrue(res["should_call_slm"])
        self.assertTrue(case["findings"][0]["pending_mitre_refresh"])
        self.assertEqual(case["findings"][0]["feature_reanalysis_count"], 1)


if __name__ == "__main__":
    unittest.main()
