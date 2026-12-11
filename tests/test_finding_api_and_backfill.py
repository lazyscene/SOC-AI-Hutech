"""Tests for Task 5: persistent state backfill, scoped memory context, and /findings HTTP routes."""

import json
import os
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

os.environ["SOC_DISABLE_STATE_PERSISTENCE"] = "1"
AGENT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "agent"))
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

from core.case_manager import finalize_case_analysis, ingest_alert_into_case  # noqa: E402
from web.state import STATE, get_agent_memory_context, load_persistent_state  # noqa: E402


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


class TestFindingApiAndBackfill(unittest.TestCase):
    def setUp(self):
        STATE["cases"] = []
        STATE["endpoint_containment"] = {}
        STATE["parent_incidents"] = []
        STATE["stats"]["total_cases"] = 0
        STATE["stats"]["active_cases"] = 0

    def test_load_persistent_state_backfills_legacy_case_idempotently(self):
        legacy_payload = {
            "stats": {"total_cases": 99, "active_cases": 99},
            "cases": [{
                "id": "CASE-0085",
                "domain": "NETWORK",
                "src_ip": "192.168.63.148",
                "status": "OPEN",
                "verdict": "TRUE POSITIVE",
                "mitre_tags": ["T1046 - Network Service Discovery"],
                "seen_mitre_ids": ["T1046"],
                "slm_calls": 1,
                "summary": "Legacy Nmap",
                "incident_alerts": [{
                    "alert_id": "CASE-0085-A0001",
                    "rule_id": "100101",
                    "level": 7,
                    "title": "pfSense",
                    "captured_at_ts": 1794670455.0,
                }],
            }],
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(legacy_payload, tf)
            tmp_path = tf.name
        try:
            with patch.dict(os.environ, {"SOC_DISABLE_STATE_PERSISTENCE": "0"}):
                self.assertTrue(load_persistent_state(tmp_path))
                self.assertEqual(len(STATE["cases"][0]["findings"]), 1)
                self.assertEqual(STATE["cases"][0]["findings"][0]["verdict"], "TRUE POSITIVE")
                self.assertEqual(STATE["stats"]["total_cases"], 1)
                self.assertEqual(STATE["stats"]["active_cases"], 1)

                # Idempotent reload yields identical Finding count and verdict
                first_fid = STATE["cases"][0]["findings"][0]["id"]
                self.assertTrue(load_persistent_state(tmp_path))
                self.assertEqual(len(STATE["cases"][0]["findings"]), 1)
                self.assertEqual(STATE["cases"][0]["findings"][0]["id"], first_fid)
                self.assertEqual(STATE["cases"][0]["findings"][0]["verdict"], "TRUE POSITIVE")
        finally:
            os.unlink(tmp_path)

    def test_memory_context_and_findings_http_routes(self):
        with patch("core.case_manager.save_persistent_state"):
            r1 = ingest_alert_into_case(
                {
                    "source": "pfSense",
                    "rule_id": "100101",
                    "level": 7,
                    "title": "pfSense",
                    "src_ip": "192.168.63.148",
                    "victim_ip": "192.168.214.10",
                    "dest_port": 22,
                },
                now_ts=100.0,
            )
            for port in (23, 80, 443, 3389):
                ingest_alert_into_case(
                    {
                        "source": "pfSense",
                        "rule_id": "100101",
                        "level": 7,
                        "title": "pfSense",
                        "src_ip": "192.168.63.148",
                        "victim_ip": "192.168.214.10",
                        "dest_port": port,
                    },
                    now_ts=101.0,
                )
            r2 = ingest_alert_into_case(
                {
                    "source": "pfSense / Suricata Syslog",
                    "rule_id": "100200",
                    "level": 12,
                    "title": "Suricata NIDS: ET EXPLOIT SQLi",
                    "src_ip": "192.168.63.148",
                    "victim_ip": "192.168.214.10",
                    "dest_port": 80,
                },
                now_ts=110.0,
            )
            cid = r1["case"]["id"]
            finalize_case_analysis(
                cid,
                verdict="TRUE POSITIVE",
                mitre_tags=["T1046 - Network Service Discovery"],
                summary_text="Scan",
                finding_id=r1["finding_id"],
            )

        mem_fw = get_agent_memory_context(src_ip="192.168.63.148", case_id=cid, finding_id=r1["finding_id"])
        self.assertIn("[Sibling Findings Summary]", mem_fw)
        self.assertIn("chạm 5 cổng đích", mem_fw)

        mem = get_agent_memory_context(src_ip="192.168.63.148", case_id=cid, finding_id=r2["finding_id"])
        self.assertIn("[Sibling Findings Summary]", mem)
        self.assertIn("KHÔNG kế thừa", mem)
        # NET_IDS sibling must use scoped features (1 port), not inherit NET_FW:100101's 5 ports
        self.assertIn("chạm 1 cổng đích", mem)
        self.assertIn("Rule IDs ghi nhận: 100200.", mem)
        self.assertNotIn("chạm 5 cổng đích", mem)

        get_findings_route = _import_route("get_case_findings")
        replay_case_route = _import_route("replay_case")
        replay_finding_route = _import_route("replay_case_finding")

        res = get_findings_route(cid)
        self.assertTrue(res["success"])
        self.assertEqual(res["case_id"], cid)
        self.assertEqual(res["total"], 2)
        self.assertEqual(len(res["findings"]), 2)
        self.assertIn("pending_finding_queue", res)

        missing_res = get_findings_route("CASE-MISSING")
        self.assertFalse(missing_res["success"])

        with patch("core.controller.try_start_case_replay", return_value=(True, False, "OK")) as mock_replay:
            self.assertTrue(replay_case_route(cid)["success"])
            mock_replay.assert_called_with(cid, finding_id=None)
            self.assertTrue(replay_case_route(cid, {"finding_id": r2["finding_id"]})["success"])
            mock_replay.assert_called_with(cid, finding_id=r2["finding_id"])
            self.assertTrue(replay_finding_route(cid, r2["finding_id"])["success"])
            mock_replay.assert_called_with(cid, finding_id=r2["finding_id"])

        with patch("core.controller.try_start_case_replay", return_value=(False, True, "Busy")) as mock_busy:
            busy_case = replay_case_route(cid)
            self.assertFalse(busy_case["success"])
            self.assertTrue(busy_case["busy"])
            mock_busy.assert_called_with(cid, finding_id=None)

            busy_fnd = replay_finding_route(cid, r2["finding_id"])
            self.assertFalse(busy_fnd["success"])
            self.assertTrue(busy_fnd["busy"])
            mock_busy.assert_called_with(cid, finding_id=r2["finding_id"])

        # Missing Finding rejection through real try_start_case_replay
        rej_body = replay_case_route(cid, {"finding_id": "FND-MISSING-99"})
        self.assertFalse(rej_body["success"])
        self.assertFalse(rej_body["busy"])
        self.assertIn("FND-MISSING-99", rej_body["message"])

        rej_path = replay_finding_route(cid, "FND-MISSING-99")
        self.assertFalse(rej_path["success"])
        self.assertFalse(rej_path["busy"])
        self.assertIn("FND-MISSING-99", rej_path["message"])

    def test_get_case_findings_returns_deepcopy_and_replay_rejects_blank_finding_id(self):
        with patch("core.case_manager.save_persistent_state"):
            r1 = ingest_alert_into_case(
                {
                    "source": "pfSense",
                    "rule_id": "100101",
                    "level": 7,
                    "title": "pfSense",
                    "src_ip": "192.168.63.160",
                    "victim_ip": "192.168.214.10",
                    "dest_port": 22,
                },
                now_ts=100.0,
            )
            cid = r1["case"]["id"]
            r1["case"]["is_analyzing"] = True
            r1["case"]["analyzing_since_ts"] = 105.0
            ingest_alert_into_case(
                {
                    "source": "pfSense / Suricata Syslog",
                    "rule_id": "100200",
                    "level": 12,
                    "title": "Suricata NIDS: ET EXPLOIT SQLi",
                    "src_ip": "192.168.63.160",
                    "victim_ip": "192.168.214.10",
                    "dest_port": 80,
                },
                now_ts=110.0,
            )
            r1["case"]["is_analyzing"] = False

        get_findings_route = _import_route("get_case_findings")
        replay_finding_route = _import_route("replay_case_finding")

        res = get_findings_route(cid)
        self.assertTrue(res["success"])
        self.assertEqual(len(res["findings"]), 2)
        self.assertEqual(len(res["pending_finding_queue"]), 1)

        orig_alert_count = len(STATE["cases"][0]["findings"][0]["alerts"])
        orig_queue_reason = STATE["cases"][0]["pending_finding_queue"][0]["reason"]
        res["findings"][0]["verdict"] = "MUTATED"
        res["findings"][0]["alerts"].append({"alert_id": "FAKE"})
        res["findings"][0]["mitre_tags"].append("T9999")
        res["pending_finding_queue"][0]["reason"] = "MUTATED_QUEUE"

        self.assertNotEqual(STATE["cases"][0]["findings"][0]["verdict"], "MUTATED")
        self.assertEqual(len(STATE["cases"][0]["findings"][0]["alerts"]), orig_alert_count)
        self.assertNotIn("T9999", STATE["cases"][0]["findings"][0]["mitre_tags"])
        self.assertEqual(STATE["cases"][0]["pending_finding_queue"][0]["reason"], orig_queue_reason)

        with patch("core.controller.try_start_case_replay") as mock_replay:
            blank_res = replay_finding_route(cid, "   ")
            empty_res = replay_finding_route(cid, "")
        self.assertFalse(blank_res["success"])
        self.assertFalse(blank_res["busy"])
        self.assertFalse(empty_res["success"])
        self.assertFalse(empty_res["busy"])
        mock_replay.assert_not_called()


if __name__ == "__main__":
    unittest.main()
