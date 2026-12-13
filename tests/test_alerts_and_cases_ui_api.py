"""Unit & Integration Tests for Individual Alert Detail, Metadata Editing & Case Notes API."""

import os
import re
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

os.environ["SOC_DISABLE_STATE_PERSISTENCE"] = "1"

AGENT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "agent"))
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)


def _import_web_routes():
    try:
        from web.routes import (
            get_alert_detail,
            get_alerts,
            get_state,
            patch_alert,
            patch_case_note,
        )
        return get_state, get_alerts, get_alert_detail, patch_alert, patch_case_note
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
            from web.routes import (
                get_alert_detail,
                get_alerts,
                get_state,
                patch_alert,
                patch_case_note,
            )
            return get_state, get_alerts, get_alert_detail, patch_alert, patch_case_note


from core.case_manager import (  # noqa: E402
    ensure_all_case_alert_ids,
    get_alert_by_id,
    get_case_by_id,
    ingest_alert_into_case,
    list_all_alerts,
    update_alert_metadata,
    update_case_note,
)
from core.models import AlertEvent  # noqa: E402
from web.state import STATE, load_persistent_state, save_persistent_state  # noqa: E402


class TestAlertsAndCasesMetadataApi(unittest.TestCase):
    def setUp(self):
        STATE["cases"] = []
        STATE["parent_incidents"] = []
        STATE["assets"] = []
        STATE["contingency_rooms"] = []
        STATE["tactical_decisions"] = []
        STATE["endpoint_containment"] = {}
        STATE["agent_ip_registry"] = {}
        STATE["control_audit_logs"] = []
        STATE["guardrail_events"] = []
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

    def test_alert_event_keeps_up_to_2000_chars_full_log(self):
        long_log = "X" * 1800 + "END_MARKER"
        ev = AlertEvent(
            source="Wazuh SIEM",
            rule_id="100200",
            level=10,
            title="Suricata long payload",
            agent="wazuh",
            full_log=long_log + ("Y" * 500),
        )
        d = ev.to_dict()
        self.assertEqual(len(d["full_log"]), 2000)
        self.assertIn("END_MARKER", d["full_log"])

    def test_ingest_assigns_deterministic_alert_ids_and_legacy_backfill(self):
        r1 = ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 10,
                "title": "Nmap SYN scan",
                "src_ip": "192.168.63.140",
                "dest_ip": "192.168.214.10",
                "victim_ip": "192.168.214.10",
            },
            now_ts=1700000000.0,
        )
        r2 = ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100201",
                "level": 12,
                "title": "Exploit attempt",
                "src_ip": "192.168.63.140",
                "dest_ip": "192.168.214.10",
                "victim_ip": "192.168.214.10",
            },
            now_ts=1700000010.0,
        )
        c1 = r1["case"]
        self.assertEqual(c1["id"], "CASE-0001")
        self.assertEqual(c1["incident_alerts"][0]["alert_id"], "ALT-0001-001")
        self.assertEqual(r2["case"]["incident_alerts"][1]["alert_id"], "ALT-0001-002")

        # Legacy state backfill without overwriting existing fields
        STATE["cases"].append(
            {
                "id": "CASE-0009",
                "domain": "ENDPOINT",
                "status": "OPEN",
                "incident_alerts": [
                    {"rule_id": "554", "level": 7, "title": "Legacy FIM 1", "captured_at_ts": 1700000001.0},
                    {"rule_id": "550", "level": 8, "title": "Legacy FIM 2", "captured_at_ts": 1700000002.0},
                ],
            }
        )
        ensure_all_case_alert_ids()
        ensure_all_case_alert_ids()  # Idempotent second call
        legacy_case = get_case_by_id("CASE-0009")
        self.assertEqual(legacy_case["analyst_note"], "")
        self.assertEqual(legacy_case["incident_alerts"][0]["alert_id"], "ALT-0009-001")
        self.assertEqual(legacy_case["incident_alerts"][1]["alert_id"], "ALT-0009-002")
        self.assertEqual(legacy_case["incident_alerts"][0]["triage_status"], "NEW")
        self.assertEqual(legacy_case["incident_alerts"][0]["tags"], [])

    def test_list_all_alerts_filters_and_sorting(self):
        ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 8,
                "title": "Port scan",
                "src_ip": "192.168.63.140",
                "victim_ip": "192.168.214.10",
            },
            now_ts=1700000000.0,
        )
        ingest_alert_into_case(
            {
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 12,
                "title": "Malicious EICAR dropped",
                "agent_id": "002",
                "agent": "victim-linux-server",
                "victim_ip": "192.168.214.10",
                "file_path": "/tmp/eicar.com",
                "primary_hash": "44d88612fea8a8f36de82e1278abb02f",
            },
            now_ts=1700000050.0,
        )
        ok, _, _, _ = update_alert_metadata(
            "ALT-0002-001",
            note="Verified EICAR lab sample",
            tags="eicar, confirmed",
            triage_status="CONFIRMED_TP",
        )
        self.assertTrue(ok)

        all_items = list_all_alerts()
        self.assertEqual([a["alert_id"] for a in all_items], ["ALT-0002-001", "ALT-0001-001"])
        self.assertEqual(len(list_all_alerts(domain="ENDPOINT")), 1)
        self.assertEqual(len(list_all_alerts(case_id="CASE-0001")), 1)
        self.assertEqual(len(list_all_alerts(status="CONFIRMED_TP")), 1)
        self.assertEqual(len(list_all_alerts(min_level=10)), 1)
        self.assertEqual(len(list_all_alerts(query="eicar")), 1)
        self.assertEqual(len(list_all_alerts(query="44d88612")), 1)
        self.assertEqual(len(list_all_alerts(query="192.168.63.140")), 1)

    def test_update_alert_metadata_partial_validation_and_persistence(self):
        ingest_alert_into_case(
            {
                "source": "Wazuh SIEM",
                "rule_id": "60122",
                "level": 9,
                "title": "Windows logon failure",
                "agent_id": "003",
                "victim_ip": "192.168.45.17",
            },
            now_ts=1700000100.0,
        )

        # Invalid triage status rejected
        ok_bad, _, _, msg_bad = update_alert_metadata("ALT-0001-001", triage_status="BOGUS")
        self.assertFalse(ok_bad)
        self.assertIn("không hợp lệ", msg_bad)

        # Comma-string tags + note
        ok1, alert1, _, _ = update_alert_metadata(
            "ALT-0001-001",
            note="  Kiểm tra tài khoản admin ",
            tags="brute-force, VERIFIED, brute-force, win10",
            triage_status="investigating",
        )
        self.assertTrue(ok1)
        self.assertEqual(alert1["note"], "Kiểm tra tài khoản admin")
        self.assertEqual(alert1["tags"], ["brute-force", "VERIFIED", "win10"])
        self.assertEqual(alert1["triage_status"], "INVESTIGATING")
        self.assertIsNotNone(alert1["updated_at"])

        # Partial update of only triage_status keeps existing note & tags
        ok2, alert2, _, _ = update_alert_metadata("ALT-0001-001", triage_status="FALSE_POSITIVE")
        self.assertTrue(ok2)
        self.assertEqual(alert2["note"], "Kiểm tra tài khoản admin")
        self.assertEqual(alert2["tags"], ["brute-force", "VERIFIED", "win10"])
        self.assertEqual(alert2["triage_status"], "FALSE_POSITIVE")

        # Update case analyst note
        ok_cn, case_cn, _ = update_case_note("CASE-0001", "Đã xác minh từ team IT.")
        self.assertTrue(ok_cn)
        self.assertEqual(case_cn["analyst_note"], "Đã xác minh từ team IT.")

        # Persistence roundtrip
        with tempfile.TemporaryDirectory() as tmpdir:
            sf = os.path.join(tmpdir, "soc_state.json")
            with patch.dict(os.environ, {"SOC_DISABLE_STATE_PERSISTENCE": "0"}):
                self.assertTrue(save_persistent_state(sf))
                STATE["cases"] = []
                self.assertTrue(load_persistent_state(sf))

        _, reloaded_alert = get_alert_by_id("ALT-0001-001")
        reloaded_case = get_case_by_id("CASE-0001")
        self.assertIsNotNone(reloaded_alert)
        self.assertEqual(reloaded_alert["note"], "Kiểm tra tài khoản admin")
        self.assertEqual(reloaded_alert["tags"], ["brute-force", "VERIFIED", "win10"])
        self.assertEqual(reloaded_alert["triage_status"], "FALSE_POSITIVE")
        self.assertEqual(reloaded_case["analyst_note"], "Đã xác minh từ team IT.")

    def test_web_routes_alerts_and_case_note(self):
        get_state, get_alerts, get_alert_detail, patch_alert, patch_case_note = _import_web_routes()
        ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 10,
                "title": "Test Web Route Alert",
                "src_ip": "192.168.63.200",
                "victim_ip": "192.168.214.10",
            },
            now_ts=1700000200.0,
        )

        st = get_state()
        self.assertEqual(st["cases"][0]["incident_alerts"][0]["alert_id"], "ALT-0001-001")

        listed = get_alerts()
        self.assertEqual(listed["total"], 1)
        self.assertEqual(listed["alerts"][0]["alert_id"], "ALT-0001-001")

        detail = get_alert_detail("ALT-0001-001")
        self.assertTrue(detail["success"])
        self.assertEqual(detail["alert"]["case_id"], "CASE-0001")

        patched = patch_alert("ALT-0001-001", {"note": "Note từ Web UI", "tags": ["verified"], "triage_status": "CONFIRMED_TP"})
        self.assertTrue(patched["success"])
        self.assertEqual(patched["alert"]["note"], "Note từ Web UI")
        self.assertEqual(patched["alert"]["tags"], ["verified"])
        self.assertEqual(patched["alert"]["triage_status"], "CONFIRMED_TP")

        case_patched = patch_case_note("CASE-0001", {"note": "Case note từ Web UI"})
        self.assertTrue(case_patched["success"])
        self.assertEqual(case_patched["case"]["analyst_note"], "Case note từ Web UI")

    def test_index_html_injects_static_asset_cache_busters(self):
        try:
            from web.routes import _render_index_html_with_asset_versions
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
                from web.routes import _render_index_html_with_asset_versions

        html = _render_index_html_with_asset_versions()
        static_refs = re.findall(r"""(?:src|href)=["'](/static/(?:js|css|vendor)/[^"']+)["']""", html)
        self.assertGreaterEqual(len(static_refs), 10)
        for ref in static_refs:
            self.assertRegex(ref, r"""^/static/(?:js|css|vendor)/[^"']+\?v=\d+$""")
        unversioned = re.findall(r"""(?:src|href)=["']/static/(?:js|css)/[^"'?]+["']""", html)
        self.assertEqual(unversioned, [])

    def test_escalate_case_room_modal_and_atomic_room_creation(self):
        try:
            from web.routes import _render_index_html_with_asset_versions, add_contingency_room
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
                from web.routes import _render_index_html_with_asset_versions, add_contingency_room

        html = _render_index_html_with_asset_versions()
        for required_id in (
            'id="modal-escalate-case-room"',
            'id="escalate-mode-existing-btn"',
            'id="escalate-mode-new-btn"',
            'id="escalate-new-room-name"',
        ):
            self.assertIn(required_id, html)

        ingested = ingest_alert_into_case(
            {
                "source": "Wazuh SIEM",
                "rule_id": "100255",
                "level": 12,
                "title": "Lateral movement SMB",
                "src_ip": "185.220.101.44",
                "victim_ip": "192.168.1.50",
            },
            now_ts=1700000300.0,
        )
        case_id = ingested["case"]["id"]

        created = add_contingency_room(
            {
                "name": f"War Room {case_id}",
                "stage": "Containment",
                "priority": "CRITICAL",
                "case_ids": [case_id],
            }
        )
        self.assertTrue(created["success"])
        room = created["room"]
        self.assertEqual(room["status"], "OPEN")
        self.assertEqual(room["stage"], "Containment")
        self.assertEqual(room["priority"], "CRITICAL")
        self.assertIn(case_id, room["case_ids"])
        self.assertTrue(any(r["id"] == room["id"] and case_id in r["case_ids"] for r in created["rooms"]))

    def test_rooms_directory_uses_severity_tile_grid(self):
        try:
            from web.routes import _render_index_html_with_asset_versions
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
                from web.routes import _render_index_html_with_asset_versions

        html = _render_index_html_with_asset_versions()
        self.assertIn('id="rooms-active-grid"', html)
        self.assertIn('id="rooms-archived-grid"', html)
        self.assertNotIn('id="rooms-active-table-body"', html)

        css_path = os.path.join(AGENT_DIR, "web", "static", "css", "iris-theme.css")
        with open(css_path, "r", encoding="utf-8") as fh:
            css_text = fh.read()
        for cls_name in (
            ".soc-room-tile-critical",
            ".soc-room-tile-high",
            ".soc-room-tile-medium",
            ".soc-room-tile-low",
        ):
            self.assertIn(cls_name, css_text)

    def test_cases_page_has_date_grouping_and_filters(self):
        try:
            from web.routes import _render_index_html_with_asset_versions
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
                from web.routes import _render_index_html_with_asset_versions

        html = _render_index_html_with_asset_versions()
        for required_id in (
            'id="case-filter-date"',
            'id="case-filter-date-custom"',
            'id="btn-toggle-all-case-dates"',
        ):
            self.assertIn(required_id, html)

        css_path = os.path.join(AGENT_DIR, "web", "static", "css", "iris-theme.css")
        with open(css_path, "r", encoding="utf-8") as fh:
            css_text = fh.read()
        self.assertIn(".case-date-group-row", css_text)

        store_path = os.path.join(AGENT_DIR, "web", "static", "js", "core", "store.js")
        with open(store_path, "r", encoding="utf-8") as fh:
            store_js = fh.read()
        self.assertIn("caseDateGroupToggles", store_js)

        cases_js_path = os.path.join(AGENT_DIR, "web", "static", "js", "modules", "cases.js")
        with open(cases_js_path, "r", encoding="utf-8") as fh:
            cases_js = fh.read()
        for symbol in (
            "_toVnDateParts",
            "_getCaseActivityTs",
            "onCaseDateFilterChange",
            "toggleCaseDateGroup",
            "toggleAllCaseDateGroups",
        ):
            self.assertIn(symbol, cases_js)

    def test_revert_confirm_modal_prevents_viewport_overflow(self):
        html_path = os.path.join(AGENT_DIR, "web", "templates", "index.html")
        with open(html_path, "r", encoding="utf-8") as fh:
            html = fh.read()

        modal_start = html.index('id="modal-confirm-revert"')
        modal_end = html.index("<script", modal_start)
        modal_html = html[modal_start:modal_end]

        for required_fragment in (
            "max-h-[90vh]",
            "flex flex-col overflow-hidden",
            'id="revert-modal-body"',
            "flex-1 min-h-0 overflow-y-auto",
            'id="revert-modal-header-meta"',
            "break-all",
            'id="btn-confirm-revert-submit"',
            "shrink-0 flex flex-wrap justify-end",
        ):
            self.assertIn(required_fragment, modal_html)

        # Sibling modals also carry viewport-height overflow guards
        for modal_id in ("modal-create-room", "modal-escalate-case-room", "modal-create-decision"):
            start = html.index(f'id="{modal_id}"')
            snippet = html[start : start + 450]
            self.assertIn("max-h-[90vh]", snippet)
            self.assertIn("overflow-y-auto", snippet)

        rooms_js_path = os.path.join(AGENT_DIR, "web", "static", "js", "modules", "controls.js")
        with open(rooms_js_path, "r", encoding="utf-8") as fh:
            controls_js = fh.read()

        fn_start = controls_js.index("function revertDecisionItem(")
        fn_end = controls_js.index("function closeRevertConfirmModal()", fn_start)
        fn_body = controls_js[fn_start:fn_end]

        for required_js in (
            "max-h-40 overflow-y-auto",
            "break-all",
            "break-words",
            "revert-modal-body",
            "scrollTop = 0",
        ):
            self.assertIn(required_js, fn_body)

    def test_global_decisions_api_create_without_room_and_flag_asset_guard(self):
        try:
            from web.routes import execute_global_decision, list_decisions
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
                from web.routes import execute_global_decision, list_decisions

        # 1. Create global BLOCK_IP decision with room_id == "" and no attached room
        ingested = ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 10,
                "title": "Standalone attacker scan",
                "src_ip": "198.51.100.77",
                "victim_ip": "192.168.214.10",
            },
            now_ts=1700000400.0,
        )
        unattached_cid = ingested["case"]["id"]

        with patch("tools.firewall_tools.tool_block_firewall_ip", return_value="OK blocked"):
            res = execute_global_decision(
                {
                    "room_id": "",
                    "case_id": unattached_cid,
                    "action_type": "BLOCK_IP",
                    "target": "198.51.100.77",
                    "reason": "Manual global block from Controls ledger",
                    "ttl_seconds": 3600,
                }
            )
        self.assertTrue(res["success"])
        dec = res["decision"]
        self.assertEqual(dec["room_id"], "")
        self.assertEqual(dec["status"], "ACTIVE")
        self.assertEqual(dec["source_case_id"], unattached_cid)
        listed = list_decisions()
        self.assertTrue(any(d["id"] == dec["id"] and d["room_id"] == "" for d in listed["decisions"]))

        # 2. FLAG_ASSET without room_id remains rejected
        res_flag = execute_global_decision(
            {
                "room_id": "",
                "action_type": "FLAG_ASSET",
                "target": "ASSET-0001",
                "reason": "Missing room test",
            }
        )
        self.assertFalse(res_flag["success"])
        self.assertIn("Room", res_flag["message"])

        # 3. If case_id is already attached to an open Room, empty room_id auto-associates cleanly
        ingested_attached = ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100201",
                "level": 11,
                "title": "Room-linked attacker",
                "src_ip": "198.51.100.88",
                "victim_ip": "192.168.214.10",
            },
            now_ts=1700000450.0,
        )
        attached_cid = ingested_attached["case"]["id"]
        from core.contingency_room import create_contingency_room

        ok_r, room_obj, _ = create_contingency_room({"name": "Campaign Alpha", "case_ids": [attached_cid]})
        self.assertTrue(ok_r)
        with patch("tools.firewall_tools.tool_block_firewall_ip", return_value="OK blocked"):
            res_auto = execute_global_decision(
                {
                    "room_id": "",
                    "case_id": attached_cid,
                    "action_type": "BLOCK_IP",
                    "target": "198.51.100.88",
                    "reason": "Auto associate room",
                }
            )
        self.assertTrue(res_auto["success"])
        self.assertEqual(res_auto["decision"]["room_id"], room_obj["id"])

    def test_controls_view_and_room_3tab_and_fullbleed_ui_contracts(self):
        try:
            from web.routes import _render_index_html_with_asset_versions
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
                from web.routes import _render_index_html_with_asset_versions

        html = _render_index_html_with_asset_versions()
        for required_fragment in (
            'id="btn-toggle-controls"',
            'id="btn-controls-count"',
            'id="app-main"',
            'id="view-controls"',
            'id="controls-panel"',
            'id="controls-kpi-strip"',
            'id="controls-active-scope-bar"',
            'id="controls-split-view"',
            'id="controls-queue-list"',
            'id="controls-detail-canvas"',
            'id="dec-room-id"',
            'id="stream-decision-pane"',
            '/static/js/modules/controls.js?v=',
        ):
            self.assertIn(required_fragment, html)

        # Both Alerts and Controls panels share the full-bleed surface class
        alert_panel_idx = html.index('id="alert-panel"')
        self.assertIn("iris-fullbleed-surface", html[alert_panel_idx : alert_panel_idx + 120])
        controls_panel_idx = html.index('id="controls-panel"')
        self.assertIn("iris-fullbleed-surface", html[controls_panel_idx : controls_panel_idx + 120])

        # Room Decisions subtab is removed (Rooms keeps 3 tabs + Stream Live Decisions)
        self.assertNotIn('id="room-subtab-decisions"', html)
        self.assertNotIn('id="room-sec-decisions"', html)

        controls_js_path = os.path.join(AGENT_DIR, "web", "static", "js", "modules", "controls.js")
        with open(controls_js_path, "r", encoding="utf-8") as fh:
            controls_js = fh.read()
        for symbol in (
            "_buildControlGroups",
            "openControlDecision",
            "openControlsForRoom",
            "openControlsForCase",
            "onCreateDecisionRoomChange",
            "resetControlsFilters",
            "switchView('controls', { preserveDetail: true })",
        ):
            self.assertIn(symbol, controls_js)

        shell_js_path = os.path.join(AGENT_DIR, "web", "static", "js", "core", "shell.js")
        with open(shell_js_path, "r", encoding="utf-8") as fh:
            shell_js = fh.read()
        self.assertIn("if (viewName === 'controls' && !opts.preserveDetail)", shell_js)
        self.assertIn("resetControlsFilters({ skipRender: true })", shell_js)

        cases_js_path = os.path.join(AGENT_DIR, "web", "static", "js", "modules", "cases.js")
        with open(cases_js_path, "r", encoding="utf-8") as fh:
            cases_js = fh.read()
        self.assertIn("d.control_cases", cases_js)
        self.assertIn("d.source_case_id", cases_js)
        self.assertIn("_renderCaseActiveControlsCard", cases_js)

    def test_sidebar_badge_daily_seen_reset_and_overflow_contracts(self):
        with open(os.path.join(AGENT_DIR, "web", "templates", "index.html"), "r", encoding="utf-8") as fh:
            index_html = fh.read()
        for bid in ("btn-case-count", "btn-alert-count", "btn-controls-count", "btn-room-count", "btn-asset-count"):
            idx = index_html.index(f'id="{bid}"')
            snippet = index_html[idx : idx + 120]
            self.assertIn("sidebar-badge shrink-0 whitespace-nowrap", snippet)

        with open(os.path.join(AGENT_DIR, "web", "static", "css", "iris-theme.css"), "r", encoding="utf-8") as fh:
            css_text = fh.read()
        self.assertIn(".sidebar-badge {\n    flex-shrink: 0;\n    white-space: nowrap;", css_text)
        self.assertIn(".sidebar-collapsed .sidebar-badge", css_text)

        with open(os.path.join(AGENT_DIR, "web", "static", "js", "core", "utils.js"), "r", encoding="utf-8") as fh:
            utils_js = fh.read()
        for sym in ("formatCompactBadgeCount", "getVnStartOfTodayTsSec", "getAlertTimestampSec"):
            self.assertIn(sym, utils_js)

        with open(os.path.join(AGENT_DIR, "web", "static", "js", "app.js"), "r", encoding="utf-8") as fh:
            app_js = fh.read()
        for sym in ("loadAlertsSeenState", "computeAlertBadgeStats", "markAlertsAsSeen", "updateSidebarBadges"):
            self.assertIn(sym, app_js)

        with open(os.path.join(AGENT_DIR, "web", "static", "js", "core", "shell.js"), "r", encoding="utf-8") as fh:
            shell_js = fh.read()
        self.assertIn("if (viewName === 'alerts' && typeof markAlertsAsSeen === 'function')", shell_js)


if __name__ == "__main__":
    unittest.main()
