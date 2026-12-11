import os, sys, threading, unittest
from unittest.mock import patch

os.environ["SOC_DISABLE_STATE_PERSISTENCE"] = "1"
AGENT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "agent"))
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

from core.case_manager import _CASE_LOCK, finalize_case_analysis, ingest_alert_into_case
from core.controller import (
    _ACTIVE_CASE_REPLAYS,
    _CASE_EXEC_LOCKS_GUARD,
    _get_case_exec_lock,
    is_case_busy,
    replay_case_alerts,
    run_agent_loop,
    try_start_case_replay,
)
from core.finding_engine import dequeue_next_pending_finding, ensure_case_findings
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

    def test_try_start_case_replay_busy_skips_ensure_case_findings_and_rolls_back_on_invalid_finding(self):
        legacy_case = {
            "id": "CASE-9991",
            "domain": "NETWORK",
            "src_ip": "192.168.63.151",
            "status": "OPEN",
            "is_analyzing": True,
            "incident_alerts": [
                {"alert_id": "ALT-9991-001", "rule_id": "100101", "level": 7, "title": "pfSense Block", "src_ip": "192.168.63.151"}
            ],
        }
        STATE["cases"] = [legacy_case]
        with patch("core.controller.ensure_case_findings", wraps=ensure_case_findings) as mock_ensure:
            ok_busy, is_busy, _ = try_start_case_replay("CASE-9991")
        self.assertFalse(ok_busy)
        self.assertTrue(is_busy)
        mock_ensure.assert_not_called()
        self.assertNotIn("findings", legacy_case)

        legacy_case["is_analyzing"] = False
        ok_bad, busy_bad, _ = try_start_case_replay("CASE-9991", finding_id="FND-MISSING")
        self.assertFalse(ok_bad)
        self.assertFalse(busy_bad)
        self.assertFalse(legacy_case["is_analyzing"])
        self.assertFalse(is_case_busy("CASE-9991"))

    def test_queued_followup_handoff_dequeues_under_case_lock_and_keeps_is_analyzing_true(self):
        dequeue_lock_held = []
        is_analyzing_at_spawn = []
        replay_busy_during_handoff = []
        spawned_threads = []
        followup_entered = threading.Event()
        call_count = {"n": 0}
        real_thread = threading.Thread

        def fake_ollama(messages, tools=None):
            call_count["n"] += 1
            if call_count["n"] == 1:
                ingest_alert_into_case(
                    {
                        "source": "pfSense / Suricata Syslog",
                        "rule_id": "100200",
                        "level": 12,
                        "title": "Suricata NIDS: ET EXPLOIT SQLi Midflight",
                        "src_ip": "192.168.63.152",
                        "victim_ip": "192.168.214.10",
                    },
                    now_ts=130.0,
                )
                return {"message": {"role": "assistant", "content": '{"verdict": "SUSPICIOUS", "mitre": ["T1046"], "threat_intelligence": "WAN", "reasoning": "Scan"}'}}
            followup_entered.set()
            return {"message": {"role": "assistant", "content": '{"verdict": "TRUE POSITIVE", "mitre": ["T1190"], "threat_intelligence": "Malicious", "reasoning": "SQLi"}'}}

        def wrapped_dequeue(case_arg):
            probe_res = []
            def _probe():
                acq = _CASE_LOCK.acquire(blocking=False)
                if acq:
                    _CASE_LOCK.release()
                probe_res.append(not acq)
            t = real_thread(target=_probe)
            t.start()
            t.join(timeout=1.0)
            dequeue_lock_held.extend(probe_res)
            return dequeue_next_pending_finding(case_arg)

        def wrapped_thread(*args, **kwargs):
            case_obj = STATE["cases"][0]
            is_analyzing_at_spawn.append(bool(case_obj.get("is_analyzing")))
            ok_r, busy_r, _ = try_start_case_replay(case_obj["id"])
            replay_busy_during_handoff.append((ok_r, busy_r))
            th = real_thread(*args, **kwargs)
            spawned_threads.append(th)
            return th

        with patch("core.controller.tool_check_ip_reputation", return_value="Clean"), \
             patch("core.controller.tool_block_firewall_ip", return_value="Thành công (Mock)"), \
             patch("core.controller.call_ollama", side_effect=fake_ollama), \
             patch("core.controller.dequeue_next_pending_finding", side_effect=wrapped_dequeue), \
             patch("core.controller.threading.Thread", side_effect=wrapped_thread), \
             patch("core.controller.save_persistent_state"), \
             patch("core.case_manager.save_persistent_state"):
            run_agent_loop(
                {
                    "source": "pfSense",
                    "rule_id": "100101",
                    "level": 7,
                    "title": "pfSense Block",
                    "src_ip": "192.168.63.152",
                    "victim_ip": "192.168.214.10",
                    "dest_port": 22,
                }
            )
            self.assertEqual(len(spawned_threads), 1)
            spawned_threads[0].join(timeout=3.0)

        case_obj = STATE["cases"][0]
        self.assertTrue(followup_entered.is_set())
        self.assertTrue(dequeue_lock_held)
        self.assertTrue(all(dequeue_lock_held))
        self.assertEqual(is_analyzing_at_spawn, [True])
        self.assertEqual(replay_busy_during_handoff, [(False, True)])
        self.assertFalse(case_obj["is_analyzing"])
        self.assertEqual(case_obj["findings"][1]["verdict"], "TRUE POSITIVE")
        self.assertEqual(case_obj["findings"][1]["slm_calls"], 1)
        self.assertEqual(case_obj["pending_finding_queue"], [])

    def test_try_start_case_replay_returns_busy_when_exec_lock_held_even_if_is_analyzing_false(self):
        legacy_case = {
            "id": "CASE-9992",
            "domain": "NETWORK",
            "src_ip": "192.168.63.153",
            "status": "OPEN",
            "is_analyzing": False,
            "incident_alerts": [
                {"alert_id": "ALT-9992-001", "rule_id": "100101", "level": 7, "title": "pfSense Block", "src_ip": "192.168.63.153"}
            ],
        }
        STATE["cases"] = [legacy_case]
        lock_acquired = threading.Event()
        release_lock = threading.Event()

        def _hold_exec_lock():
            with _get_case_exec_lock("CASE-9992"):
                lock_acquired.set()
                release_lock.wait(timeout=2.0)

        holder = threading.Thread(target=_hold_exec_lock, daemon=True)
        holder.start()
        try:
            self.assertTrue(lock_acquired.wait(timeout=2.0))
            self.assertFalse(legacy_case["is_analyzing"])
            with patch("core.controller.ensure_case_findings", wraps=ensure_case_findings) as mock_ensure:
                ok_busy, is_busy, _ = try_start_case_replay("CASE-9992")
            self.assertFalse(ok_busy)
            self.assertTrue(is_busy)
            mock_ensure.assert_not_called()
            self.assertNotIn("findings", legacy_case)
        finally:
            release_lock.set()
            holder.join(timeout=2.0)

    def test_worker_single_owner_cleanup_does_not_clobber_newer_run(self):
        with patch("core.case_manager.save_persistent_state"):
            r1 = ingest_alert_into_case(
                {
                    "source": "pfSense",
                    "rule_id": "100101",
                    "level": 7,
                    "title": "pfSense Block",
                    "src_ip": "192.168.63.154",
                    "victim_ip": "192.168.214.10",
                    "dest_port": 22,
                },
                now_ts=140.0,
            )
        case_obj = r1["case"]
        cid = case_obj["id"]
        orig_replay = replay_case_alerts
        real_thread = threading.Thread
        spawned = []

        def wrapped_replay(case_id_arg, finding_id=None):
            res = orig_replay(case_id_arg, finding_id=finding_id)
            with _CASE_LOCK:
                case_obj["is_analyzing"] = True
                case_obj["analyzing_since_ts"] = 999999.0
                with _CASE_EXEC_LOCKS_GUARD:
                    _ACTIVE_CASE_REPLAYS.add(cid)
            return res

        def capture_thread(*args, **kwargs):
            th = real_thread(*args, **kwargs)
            spawned.append(th)
            return th

        try:
            with patch("core.controller.tool_check_ip_reputation", return_value="Clean"), \
                 patch("core.controller.call_ollama", return_value={"message": {"role": "assistant", "content": '{"verdict": "FALSE POSITIVE", "mitre": [], "threat_intelligence": "Clean", "reasoning": "Benign"}'}}), \
                 patch("core.controller.replay_case_alerts", side_effect=wrapped_replay), \
                 patch("core.controller.threading.Thread", side_effect=capture_thread), \
                 patch("core.controller.save_persistent_state"), \
                 patch("core.case_manager.save_persistent_state"):
                ok, busy, _ = try_start_case_replay(cid)
                self.assertTrue(ok)
                self.assertFalse(busy)
                self.assertEqual(len(spawned), 1)
                spawned[0].join(timeout=3.0)

            self.assertTrue(case_obj["is_analyzing"])
            with _CASE_EXEC_LOCKS_GUARD:
                self.assertIn(cid, _ACTIVE_CASE_REPLAYS)
        finally:
            with _CASE_LOCK:
                case_obj["is_analyzing"] = False
                case_obj.pop("analyzing_since_ts", None)
                with _CASE_EXEC_LOCKS_GUARD:
                    _ACTIVE_CASE_REPLAYS.discard(cid)

    def test_is_analyzing_stays_true_during_save_persistent_state_even_without_pending_queue(self):
        analyzing_during_save = []
        busy_during_save = []

        def fake_controller_save():
            case_obj = STATE["cases"][0]
            analyzing_during_save.append(bool(case_obj.get("is_analyzing")))
            busy_during_save.append(is_case_busy(case_obj["id"]))
            return True

        with patch("core.controller.tool_check_ip_reputation", return_value="Clean"), \
             patch("core.controller.call_ollama", return_value={"message": {"role": "assistant", "content": '{"verdict": "FALSE POSITIVE", "mitre": [], "threat_intelligence": "Normal", "reasoning": "Harmless"}'}}), \
             patch("core.controller.save_persistent_state", side_effect=fake_controller_save), \
             patch("core.case_manager.save_persistent_state"):
            run_agent_loop(
                {
                    "source": "pfSense",
                    "rule_id": "100101",
                    "level": 5,
                    "title": "pfSense Block",
                    "src_ip": "192.168.63.155",
                    "victim_ip": "192.168.214.10",
                    "dest_port": 443,
                }
            )

        case_obj = STATE["cases"][0]
        self.assertEqual(case_obj.get("pending_finding_queue"), [])
        self.assertEqual(analyzing_during_save, [True])
        self.assertEqual(busy_during_save, [True])
        self.assertFalse(case_obj["is_analyzing"])
