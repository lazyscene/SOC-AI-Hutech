import os, sys, unittest
from unittest.mock import patch

os.environ["SOC_DISABLE_STATE_PERSISTENCE"] = "1"
AGENT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "agent"))
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

from core.case_manager import finalize_case_analysis, get_alert_by_id, ingest_alert_into_case, update_alert_metadata, update_case_status
from core.models import EMPTY_FILE_HASHES
from web.state import STATE

EMPTY_MD5 = "d41d8cd98f00b204e9800998ecf8427e"
assert EMPTY_MD5 in EMPTY_FILE_HASHES


class TestFindingCaseManagerAdapter(unittest.TestCase):
    def setUp(self):
        STATE["cases"] = []
        STATE["parent_incidents"] = []
        STATE["endpoint_containment"] = {}

    def test_open_fp_case_stays_open_skips_empty_file_and_ingests_malicious_drop(self):
        with patch("core.case_manager.save_persistent_state"):
            r1 = ingest_alert_into_case({"source": "Wazuh FIM (syscheck)", "rule_id": "554", "level": 5, "title": "File added.", "agent_id": "002", "agent": "victim-linux", "victim_ip": "192.168.214.10", "file_path": "/tmp/clean.txt", "primary_hash": "a" * 64}, now_ts=100.0)
            cid = r1["case"]["id"]
            finalize_case_analysis(cid, verdict="FALSE POSITIVE", summary_text="- Phan quyet: FALSE POSITIVE", alert_id=r1["alert_id"], finding_id=r1["finding_id"], file_path="/tmp/clean.txt", primary_hash="a" * 64)
            # Review Focus #1: empty 0-byte drop on OPEN FP Case stays in same Case & skips SLM
            r_empty = ingest_alert_into_case({"source": "Wazuh FIM (syscheck)", "rule_id": "554", "level": 5, "title": "File added.", "agent_id": "002", "agent": "victim-linux", "victim_ip": "192.168.214.10", "file_path": "/tmp/empty.tmp", "primary_hash": EMPTY_MD5}, now_ts=110.0)
            self.assertEqual(r_empty["case"]["id"], cid)
            self.assertFalse(r_empty["should_call_slm"])
            # Malicious drop on OPEN FP Case stays in same Case as new Finding -> Rollup TRUE POSITIVE
            r_evil = ingest_alert_into_case({"source": "Wazuh FIM (syscheck)", "rule_id": "554", "level": 5, "title": "File added.", "agent_id": "002", "agent": "victim-linux", "victim_ip": "192.168.214.10", "file_path": "/tmp/eicar.bin", "primary_hash": "44d88612fea8a8f36de82e1278abb02f"}, now_ts=120.0)
            self.assertEqual(r_evil["case"]["id"], cid)
            self.assertTrue(r_evil["should_call_slm"])
            self.assertEqual(len(STATE["cases"]), 1)
            finalize_case_analysis(cid, verdict="TRUE POSITIVE", summary_text="- Phan quyet: TRUE POSITIVE", alert_id=r_evil["alert_id"], finding_id=r_evil["finding_id"], file_path="/tmp/eicar.bin")
            self.assertEqual(r_evil["case"]["verdict"], "TRUE POSITIVE")
            # CLOSED FP Case still splits cleanly with reopened_from_case_id
            r_fp2 = ingest_alert_into_case({"source": "Wazuh FIM (syscheck)", "rule_id": "554", "level": 5, "title": "Benign", "agent_id": "009", "agent": "host9", "victim_ip": "10.0.0.9", "file_path": "/tmp/ok.txt", "primary_hash": "e" * 64}, now_ts=130.0)
            finalize_case_analysis(r_fp2["case"]["id"], verdict="FALSE POSITIVE", summary_text="FP", finding_id=r_fp2["finding_id"])
            update_case_status(r_fp2["case"]["id"], "CLOSED", "done")
            r_reopen = ingest_alert_into_case({"source": "Wazuh FIM (syscheck)", "rule_id": "554", "level": 10, "title": "Drop", "agent_id": "009", "agent": "host9", "victim_ip": "10.0.0.9", "file_path": "/tmp/bad.bin", "primary_hash": "f" * 64}, now_ts=140.0)
            self.assertEqual(r_reopen["case"].get("reopened_from_case_id"), r_fp2["case"]["id"])

    def test_post_tp_network_case_triggers_new_suricata_finding_and_syncs_alert_metadata(self):
        with patch("core.case_manager.save_persistent_state"):
            r1 = ingest_alert_into_case({"source": "pfSense", "rule_id": "100101", "level": 7, "title": "pfSense Firewall Block", "src_ip": "192.168.63.148", "victim_ip": "192.168.214.10", "dest_port": 22}, now_ts=200.0)
            cid = r1["case"]["id"]
            finalize_case_analysis(cid, verdict="TRUE POSITIVE", mitre_tags=["T1046 - Network Service Discovery"], summary_text="Port scan", alert_id=r1["alert_id"], finding_id=r1["finding_id"])
            r2 = ingest_alert_into_case({"source": "pfSense / Suricata Syslog", "rule_id": "100200", "level": 12, "title": "Suricata NIDS: ET EXPLOIT SQLi", "src_ip": "192.168.63.148", "victim_ip": "192.168.214.10", "mitre": ["T1190"]}, now_ts=210.0)
            self.assertTrue(r2["should_call_slm"])
            self.assertIn("Chữ ký IDS mới", r2["reason"])
            self.assertNotEqual(r2["finding_id"], r1["finding_id"])
            ok, view, _, _ = update_alert_metadata(r2["alert_id"], note="Confirmed SQLi", triage_status="CONFIRMED_TP")
            self.assertTrue(ok)
            self.assertEqual(view["finding_id"], r2["finding_id"])
            _, found_alert = get_alert_by_id(r2["alert_id"])
            self.assertEqual(found_alert["note"], "Confirmed SQLi")

    def test_redrop_is_scoped_to_matching_tp_finding_in_mixed_verdict_case(self):
        h_evil = "1" * 64
        h_clean = "2" * 64
        with patch("core.case_manager.save_persistent_state"):
            r_evil = ingest_alert_into_case(
                {
                    "source": "Wazuh FIM (syscheck)",
                    "rule_id": "554",
                    "level": 10,
                    "title": "File added.",
                    "event_type": "added",
                    "agent_id": "002",
                    "agent": "victim-linux",
                    "victim_ip": "192.168.214.10",
                    "file_path": "/tmp/evil.bin",
                    "primary_hash": h_evil,
                },
                now_ts=300.0,
            )
            cid = r_evil["case"]["id"]
            finalize_case_analysis(
                cid,
                verdict="TRUE POSITIVE",
                summary_text="- Phan quyet: TRUE POSITIVE",
                alert_id=r_evil["alert_id"],
                finding_id=r_evil["finding_id"],
                file_path="/tmp/evil.bin",
                primary_hash=h_evil,
            )

            r_clean = ingest_alert_into_case(
                {
                    "source": "Wazuh FIM (syscheck)",
                    "rule_id": "554",
                    "level": 5,
                    "title": "File added.",
                    "event_type": "added",
                    "agent_id": "002",
                    "agent": "victim-linux",
                    "victim_ip": "192.168.214.10",
                    "file_path": "/tmp/clean.txt",
                    "primary_hash": h_clean,
                },
                now_ts=310.0,
            )
            finalize_case_analysis(
                cid,
                verdict="FALSE POSITIVE",
                summary_text="- Phan quyet: FALSE POSITIVE",
                alert_id=r_clean["alert_id"],
                finding_id=r_clean["finding_id"],
                file_path="/tmp/clean.txt",
                primary_hash=h_clean,
            )
            self.assertEqual(r_clean["case"]["verdict"], "TRUE POSITIVE")

            r_clean_no_q = ingest_alert_into_case(
                {
                    "source": "Wazuh FIM (syscheck)",
                    "rule_id": "554",
                    "level": 5,
                    "title": "File added.",
                    "event_type": "added",
                    "agent_id": " 002 ",
                    "agent": "victim-linux",
                    "victim_ip": "192.168.214.10",
                    "file_path": "/tmp/clean.txt",
                    "primary_hash": h_clean,
                },
                now_ts=315.0,
            )
            self.assertFalse(r_clean_no_q["is_malicious_redrop"])

            r_evil_by_finding = ingest_alert_into_case(
                {
                    "source": "Wazuh FIM (syscheck)",
                    "rule_id": "554",
                    "level": 5,
                    "title": "File added.",
                    "event_type": "added",
                    "agent_id": " 002 ",
                    "agent": "victim-linux",
                    "victim_ip": "192.168.214.10",
                    "file_path": r"\tmp\evil.bin",
                    "primary_hash": h_evil,
                },
                now_ts=318.0,
            )
            self.assertTrue(r_evil_by_finding["is_malicious_redrop"])

            STATE["endpoint_containment"]["002"] = {
                "agent_id": "002",
                "quarantined_files": [r"/tmp//evil.bin"],
                "isolation_status": "NORMAL",
            }

            r_clean_again = ingest_alert_into_case(
                {
                    "source": "Wazuh FIM (syscheck)",
                    "rule_id": "554",
                    "level": 5,
                    "title": "File added.",
                    "event_type": "added",
                    "agent_id": " 002 ",
                    "agent": "victim-linux",
                    "victim_ip": "192.168.214.10",
                    "file_path": "/tmp/clean.txt",
                    "primary_hash": h_clean,
                },
                now_ts=320.0,
            )
            self.assertFalse(r_clean_again["is_malicious_redrop"])

            r_evil_again = ingest_alert_into_case(
                {
                    "source": "Wazuh FIM (syscheck)",
                    "rule_id": "554",
                    "level": 5,
                    "title": "File added.",
                    "event_type": "added",
                    "agent_id": " 002 ",
                    "agent": "victim-linux",
                    "victim_ip": "192.168.214.10",
                    "file_path": r"\tmp\evil.bin",
                    "primary_hash": "3" * 64,
                },
                now_ts=330.0,
            )
            self.assertTrue(r_evil_again["is_malicious_redrop"])


if __name__ == "__main__":
    unittest.main()
