# Alert -> Finding -> Case Architecture Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement the three-tier `Alert -> Finding -> Case` backend architecture and additive Findings/Replay HTTP APIs to eliminate TP/FP verdict contamination, post-TP blind spots, and flood alert eviction while preserving all existing security and compatibility contracts.

**Architecture:** Extract Finding lifecycle logic (`derive_finding_key`, bounded per-Finding storage, fair Case projection, Priority Queue, Rollup, lazy backfill, and replay selection) into a pure deep module (`agent/core/finding_engine.py`) with zero global `STATE` or I/O imports. Keep `agent/core/case_manager.py` as the stateful Adapter owning `STATE`, locks, persistence, and `Parent Incident` correlation, enforce monotonic host-level `ISOLATED (LOCKED)` and scoped cross-Finding execution guards across `wazuh_tools.py`/`safety_gate.py`/`controller.py`, switch `controller.py` to per-Finding SLM execution + live-turn `has_blocked_ip`, and add lazy backfill plus additive `/findings` routes in `web/state.py` and `web/routes.py`.

**Tech Stack:** Native Python 3 (stdlib + FastAPI/APIRouter where installed), `unittest` test runner (`python3 -m unittest discover -s /home/oem/mini-soc-docker/tests -p "test_*.py" -v`).

**Spec:** [`docs/superpowers/specs/2026-12-11-alert-finding-case-design.md`](../specs/2026-12-11-alert-finding-case-design.md) (aligned with [`GLOSSARY.md`](../../../GLOSSARY.md)).

## Global Constraints

- Native Python stack only — zero LangChain, CrewAI, AutoGen, or LiteLLM.
- All caps and thresholds read from environment variables with exact defaults: `SOC_MAX_FINDINGS_PER_CASE=50`, `SOC_MAX_ALERTS_PER_FINDING=50`, `SOC_PENDING_FINDING_QUEUE_MAX=5`, `SOC_CASE_REPLAY_MAX_FINDINGS=5`, `SOC_CASE_ALERT_PROJECTION_CAP=200`.
- `agent/core/finding_engine.py` MUST remain a pure deep module with zero imports of `web.state`, `threading`, HTTP frameworks, or disk I/O.
- Keep the 4-level Verdict scale unchanged: `TRUE POSITIVE (4) > SUSPICIOUS (3) > UNKNOWN (2) > FALSE POSITIVE (1)`.
- Frontend (`agent/web/static/js/modules/cases.js`, `index.html`), `configs/wazuh/local_rules.xml`, Suricata `100200` ingestion rules, and `client-settings/` remain untouched.
- Keep the 5 AI-decision principles intact: code computes neutral Feature Snapshots only, AI selects MITRE labels, cross-check flags contradictions without overwriting AI labels.
- Manual Replay MUST remain strictly read-only (`READ_ONLY_TOOLS`; zero firewall blocks or endpoint AR mutations).
- Do NOT rebuild Docker containers unless explicitly requested by the user.

## Review Focus

1. **Empty 0-byte FIM drop vs. malicious drop on an OPEN `FALSE POSITIVE` Case:** New path with `EMPTY_MD5`/`EMPTY_SHA256` and no process/execution creates its isolated `EP_FILE` Finding with `should_call_slm=False` and does NOT split the OPEN FP Case; subsequent non-empty malicious drop (`EICAR_MD5`) creates its own Finding, sets `should_call_slm=True`, and rolls Case up to `TRUE POSITIVE` without splitting (pinned in **Task 2**).
2. **Coalescing window under concurrent distinct Finding:** Extra `100101` packets for the active `NET_FW:100101` Finding while `case["is_coalescing"]` is True MUST NOT enqueue duplicate follow-ups, whereas a Suricata `100200` exploit arriving during coalescing MUST enqueue into `pending_finding_queue` and drain cleanly after Run #1 (pinned in **Task 1 & Task 4**).
3. **Monotonic host-level `ISOLATED (LOCKED)` protection:** When `STATE["endpoint_containment"][agent_id]["isolation_status"] == "ISOLATED (LOCKED)"`, later malicious static Findings still run Phase 1 file quarantine, MUST NOT overwrite `isolation_status` to `"TEMP_ISOLATED"`, and MUST be denied `release_isolation` by both `safety_gate` (LLM) and Phase 2 fallback in `controller` (pinned in **Task 3**).
4. **Idempotent legacy `soc_state.json` backfill & malformed metadata:** Legacy Cases lacking `findings` (including `CASE-0085`-shaped Cases, missing `rule_id`, Windows backslashes/quoted `file_path`) backfill cleanly via `ensure_case_findings`, preserving existing `verdict`, `mitre_tags`, `summary`, `slm_calls`, and `alert_id` metadata; running twice produces identical Finding IDs with zero duplicates (pinned in **Task 1 & Task 5**).
5. **Single-Finding Replay on already-blocked IP or busy/invalid target:** Replay on an IP already in `STATE["stats"]["blocked_ips"]` MUST NOT force `has_blocked_ip=True` -> `TRUE POSITIVE`; single-Finding Replay resets ONLY the target Finding's history/MITRE tags and preserves sibling Findings before Rollup; busy Case returns `busy=True`; missing `case_id`/`finding_id` returns `success=False` (pinned in **Task 4 & Task 5**).

## File Structure

- **Create:** `agent/core/finding_engine.py` — pure deep module for `finding_key` derivation, bounded Finding buffers, Fair Alert Projection, Priority Queue, Deterministic Finding Rollup, backfill, and replay selection.
- **Create:** `tests/test_finding_engine.py`, `tests/test_finding_case_manager.py`, `tests/test_finding_containment_guards.py`, `tests/test_finding_controller_and_replay.py`, `tests/test_finding_api_and_backfill.py`.
- **Modify:** `agent/core/case_manager.py` — stateful Adapter wiring `finding_engine.py`, stopping OPEN FP Case auto-split, syncing `get_alert_by_id`/`update_alert_metadata`.
- **Modify:** `agent/tools/wazuh_tools.py`, `agent/core/safety_gate.py` — monotonic `ISOLATED (LOCKED)` protection in Phase 1 and Safety Gate.
- **Modify:** `agent/core/controller.py` — scoped `_case_has_execution_evidence` (1A), monotonic Phase 2 guard (2A), live-turn `has_blocked_ip` (3A), per-Finding SLM execution, Priority Queue drainage + legacy `pending_slm_reason` fallback, Case & Finding Replay.
- **Modify:** `agent/web/state.py`, `agent/web/routes.py` — lazy backfill on `load_persistent_state`, scoped `[Sibling Findings Summary]` memory context, additive `/findings` and Finding-replay endpoints.
- **Modify:** `tests/test_case_features_and_mitre.py`, `tests/test_tailer_and_replay_reliability.py` — update two legacy flat-Case / multi-hash assumptions to match the approved multi-Finding Rollup digest and 1-representative-per-Finding Replay rule.

---

### Task 1: Pure Deep Module `agent/core/finding_engine.py`

**Files:**
- Create: `agent/core/finding_engine.py`
- Test: `tests/test_finding_engine.py`

**Interfaces:**
- Consumes: `core.models.is_empty_file_hash`, `core.case_features.compute_case_features`, `core.parsers.extract_mitre_tags`.
- Produces (exact public signatures in `agent/core/finding_engine.py`):
  - `get_max_findings_per_case() -> int` (default `50`)
  - `get_max_alerts_per_finding() -> int` (default `50`)
  - `get_pending_finding_queue_max() -> int` (default `5`)
  - `get_case_replay_max_findings() -> int` (default `5`)
  - `get_case_alert_projection_cap() -> int` (default `200`)
  - `derive_finding_key(domain: str, alert: dict) -> tuple[str, str, str]`
  - `ingest_alert_into_findings(case: dict, alert_rec: dict, ts: float, *, is_new_case: bool = False, is_malicious_redrop: bool = False, live_features_fn=None, format_ts_fn=None) -> dict`
  - `dequeue_next_pending_finding(case: dict) -> Optional[dict]`
  - `record_finding_analysis(case: dict, finding_id: str, analysis_result: dict, *, now_ts: Optional[float] = None, format_ts_fn=None, live_features_fn=None) -> dict`
  - `ensure_case_findings(case: dict, *, live_features_fn=None, format_ts_fn=None) -> dict`
  - `select_findings_for_replay(case: dict, finding_id: Optional[str] = None, max_findings: Optional[int] = None) -> list[dict]`

- [ ] **Step 1: Write failing unit tests in `tests/test_finding_engine.py`**

```python
import ast, os, sys, unittest

AGENT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "agent"))
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

from core.finding_engine import (
    derive_finding_key,
    dequeue_next_pending_finding,
    ensure_case_findings,
    ingest_alert_into_findings,
    record_finding_analysis,
    select_findings_for_replay,
)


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

    def test_derive_finding_key_network_and_endpoint_cach2(self):
        self.assertEqual(derive_finding_key("NETWORK", {"rule_id": "100101", "title": "pfSense"})[0], "NET_FW:100101")
        k_sqli, _, _ = derive_finding_key("NETWORK", {"rule_id": "100200", "title": "Suricata NIDS: ET WEB_SERVER SQLi (1.2.3.4 -> 5.6.7.8)"})
        self.assertEqual(k_sqli, "NET_IDS:suricata nids: et web_server sqli")
        k_sys, _, _ = derive_finding_key("ENDPOINT", {"rule_id": "92203", "file_path": '"C:\\Users\\Victim2\\Downloads\\nc.exe"', "process_name": "powershell.exe"})
        k_fim, _, _ = derive_finding_key("ENDPOINT", {"rule_id": "554", "file_path": "c:/users/victim2/downloads/nc.exe", "primary_hash": "a" * 64})
        self.assertEqual(k_sys, "EP_FILE:c:/users/victim2/downloads/nc.exe")
        self.assertEqual(k_sys, k_fim)
        k_proc, _, _ = derive_finding_key("ENDPOINT", {"rule_id": "92057", "process_name": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"})
        self.assertEqual(k_proc, "EP_PROC:powershell.exe:92057")

    def test_flood_isolation_fair_projection_and_coalesce_priority_queue(self):
        case = {"id": "CASE-0085", "domain": "NETWORK", "src_ip": "192.168.63.148", "status": "OPEN",
                "verdict": "UNKNOWN", "verdict_history": [], "alert_count": 0, "slm_calls": 0,
                "incident_alerts": [], "is_analyzing": True, "is_coalescing": True}
        r0 = ingest_alert_into_findings(case, {"alert_id": "CASE-0085-A0001", "rule_id": "100101", "level": 7, "title": "pfSense", "dest_port": 22}, 100.0, is_new_case=True)
        self.assertEqual(len(case["findings"]), 1)
        self.assertFalse(r0["queued"])
        for i in range(250):
            res_fw = ingest_alert_into_findings(case, {"alert_id": f"CASE-0085-A{i+2:04d}", "rule_id": "100101", "level": 7, "title": "pfSense", "dest_port": 100 + i}, 101.0 + i * 0.01)
        # Same Finding under is_coalescing skips duplicate queue while distinct 100200 enqueues
        self.assertFalse(res_fw["queued"])
        res_sqli = ingest_alert_into_findings(case, {"alert_id": "CASE-0085-A0252", "rule_id": "100200", "level": 12, "title": "Suricata NIDS: ET EXPLOIT SQLi", "mitre": ["T1190"]}, 105.0)
        self.assertTrue(res_sqli["queued"])
        self.assertEqual(len(case["incident_alerts"]), 200)
        self.assertIn("CASE-0085-A0252", {a["alert_id"] for a in case["incident_alerts"]})
        self.assertEqual(len(case["findings"][0]["alerts"]), 50)
        nxt = dequeue_next_pending_finding(case)
        self.assertEqual(nxt["finding_id"], res_sqli["finding"]["id"])
        self.assertIsNone(dequeue_next_pending_finding(case))

    def test_rollup_excludes_fp_mitre_and_backfill_is_idempotent(self):
        case = {"id": "CASE-0090", "domain": "ENDPOINT", "agent_id": "002", "status": "OPEN",
                "verdict": "UNKNOWN", "verdict_history": [], "alert_count": 0, "slm_calls": 0, "incident_alerts": []}
        f_tp = ingest_alert_into_findings(case, {"alert_id": "A1", "rule_id": "554", "level": 5, "file_path": "/tmp/evil.bin", "primary_hash": "b" * 64, "title": "Added"}, 200.0, is_new_case=True)["finding"]
        record_finding_analysis(case, f_tp["id"], {"verdict": "TRUE POSITIVE", "mitre_tags": ["T1204 - User Execution"], "ti_summary": "MALICIOUS", "summary_text": "- Phan quyet: TRUE POSITIVE\n- Nguyen nhan: evil.bin"}, now_ts=201.0)
        f_fp = ingest_alert_into_findings(case, {"alert_id": "A2", "rule_id": "550", "level": 5, "file_path": "/tmp/ls", "primary_hash": "c" * 64, "title": "Changed"}, 205.0)["finding"]
        record_finding_analysis(case, f_fp["id"], {"verdict": "FALSE POSITIVE", "mitre_tags": ["T1565.001 - Stored Data Manipulation"], "ti_summary": "CLEAN", "summary_text": "- Phan quyet: FALSE POSITIVE\n- Nguyen nhan: system binary"}, now_ts=206.0)
        self.assertEqual(case["verdict"], "TRUE POSITIVE")
        self.assertEqual(case["seen_mitre_ids"], ["T1204"])
        self.assertIn("Tổng hợp các Finding trong Case (2 Findings):", case["summary"])
        legacy = {"id": "CASE-0085", "domain": "NETWORK", "src_ip": "192.168.63.148", "verdict": "TRUE POSITIVE",
                  "mitre_tags": ["T1046 - Network Service Discovery"], "seen_mitre_ids": ["T1046"], "slm_calls": 1,
                  "summary": "Legacy scan", "incident_alerts": [{"alert_id": "CASE-0085-A0001", "rule_id": "100101", "level": 7, "title": "pfSense", "captured_at_ts": 100.0}, {"alert_id": "CASE-0085-A0002", "title": "Missing rule metadata", "captured_at_ts": 101.0}]}
        ensure_case_findings(legacy)
        ids_1 = [f["id"] for f in legacy["findings"]]
        ensure_case_findings(legacy)
        self.assertEqual(ids_1, [f["id"] for f in legacy["findings"]])
        self.assertEqual(len(select_findings_for_replay(case)), 2)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests/test_finding_engine.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'core.finding_engine'`.

- [ ] **Step 3: Implement `agent/core/finding_engine.py`**

Implement the 5 env getters and 6 public functions cleanly (zero `web.state`/`threading`/file I/O imports):
- `derive_finding_key`: exact Network (`NET_FW:100101`, `NET_IDS:{sig_norm[:180]}`, `NET_RULE:{rule_id}`) and Endpoint Cách 2 (`EP_FILE:{norm_path}` with Sysmon `TargetFilename=...` extraction fallback, `EP_HASH:{norm_hash}`, `EP_PROC:{basename}:{rule_id}`, `EP_RULE:{rule_id}`).
- `_finding_feature_view(case, fnd)` + per-Finding `compute_case_features`: pass `src_ip=case.get("src_ip")` ONLY when `domain == "NETWORK"` and (`finding_key == "NET_FW:100101"` or `"100101"` in `fnd["rule_ids"]`) so `100101` live window traffic never leaks into sibling `NET_IDS:*` Findings.
- `ingest_alert_into_findings`: sync external `case["slm_calls"]`/`case["verdict"]` onto initial Finding if Finding `slm_calls == 0`; append bounded alert (`alerts[0]` + newest `max_alerts - 1`); enforce Finding cap (`FALSE POSITIVE -> UNKNOWN -> SUSPICIOUS -> oldest`, sparing `TRUE POSITIVE`); maintain Fair Case Alert Projection (evict oldest `idx > 0` from the `finding_id` holding maximum projected count `>= 2`); enforce Decision 4A empty-file rule (isolated `EP_FILE` Finding with `should_call_slm=False` and NO queue insertion on 0-byte hash without execution/novel rule/higher level); compute Finding-local triggers and enqueue/merge into `pending_finding_queue` when `is_analyzing=True` using priority score `(1000 if is_malicious_redrop else 0) + (500 if slm_calls == 0 else 0) + (max_level * 20) + (50 if has_feature_growth else 0)` (mirror head reason into `case["pending_slm_reason"]`).
- `dequeue_next_pending_finding`: pop index 0, re-mirror remaining head reason or pop `pending_slm_reason` if empty.
- `record_finding_analysis`: update target Finding (`reset_verdict_history`, `reset_mitre_tags` keeping non-`100101` rule-native MITRE tags on Finding, `reset_case_replay`), stamp matching alerts in both `finding["alerts"]` and `case["incident_alerts"]`, then execute Deterministic Rollup onto `case` (`verdict`, `mitre_tags`/`seen_mitre_ids` excluding FP Findings, `ti_entries`/`ti_summary`, `features`, single-Finding verbatim vs multi-Finding `Tổng hợp các Finding trong Case ({N} Findings):` digest, `case["analysis_history"]` tagged with `finding_id`/`finding_key`).
- `ensure_case_findings` & `select_findings_for_replay`: idempotent legacy Case backfill assigning `FND-<suffix>-01..NN`, preserving legacy Case summary/MITRE/TI on primary Finding; replay selection prioritizing single Finding or top `SOC_CASE_REPLAY_MAX_FINDINGS` ordered by verdict rank/level/recency (selecting latest alert with non-empty `primary_hash` if available).

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m unittest tests/test_finding_engine.py -v`
Expected: PASS (`OK`).

- [ ] **Step 5: Commit**

```bash
git add agent/core/finding_engine.py tests/test_finding_engine.py
git commit -m "feat(core): add pure finding_engine deep module for Alert->Finding->Case"
```

---

### Task 2: Stateful Adapter Integration in `agent/core/case_manager.py`

**Files:**
- Modify: `agent/core/case_manager.py:557-598,665-1062,1275-1437,1446-1578`
- Test: `tests/test_finding_case_manager.py`

**Interfaces:**
- Consumes: `core.finding_engine.{derive_finding_key, ingest_alert_into_findings, record_finding_analysis, ensure_case_findings}`
- Produces:
  - `ingest_alert_into_case(alert_summary: Dict[str, Any], now_ts: Optional[float] = None) -> Dict[str, Any]` returns existing keys (`case`, `alert_id`, `is_new_case`, `is_malicious_redrop`, `should_call_slm`, `reason`) PLUS `"finding_id": str`, `"finding_key": str`, `"is_new_finding": bool`, `"finding": dict`.
  - `finalize_case_analysis(..., finding_id: Optional[str] = None, reset_case_replay: bool = False) -> Optional[Dict[str, Any]]` resolves target `finding_id` (explicit -> matching `alert_id` -> `file_path`/`primary_hash` -> `derive_finding_key` fallback) and delegates Finding update + Rollup to `record_finding_analysis`.
  - `ensure_all_case_alert_ids() -> None` invokes `ensure_case_findings(c, format_ts_fn=_format_ts)` after ensuring `alert_id`s.
  - `get_alert_by_id(alert_id: str)` checks `finding["alerts"]` if evicted from projected `incident_alerts`; `update_alert_metadata` syncs `note`/`tags`/`triage_status`/`updated_at` across both `incident_alerts` and `finding["alerts"]`; `_enrich_alert_view` adds `finding_id` & `finding_key`.

- [ ] **Step 1: Write failing tests in `tests/test_finding_case_manager.py`**

```python
import os, sys, unittest
from unittest.mock import patch

os.environ["SOC_DISABLE_STATE_PERSISTENCE"] = "1"
AGENT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "agent"))
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

from core.case_manager import finalize_case_analysis, get_alert_by_id, ingest_alert_into_case, update_alert_metadata, update_case_status
from core.models import EMPTY_MD5
from web.state import STATE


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
            self.assertNotEqual(r2["finding_id"], r1["finding_id"])
            ok, view, _, _ = update_alert_metadata(r2["alert_id"], note="Confirmed SQLi", triage_status="CONFIRMED_TP")
            self.assertTrue(ok)
            self.assertEqual(view["finding_id"], r2["finding_id"])
            _, found_alert = get_alert_by_id(r2["alert_id"])
            self.assertEqual(found_alert["note"], "Confirmed SQLi")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests/test_finding_case_manager.py -v`
Expected: FAIL (`KeyError: 'finding_id'` / `TypeError: finalize_case_analysis() got an unexpected keyword argument 'finding_id'`).

- [ ] **Step 3: Refactor `agent/core/case_manager.py` as Adapter over `finding_engine.py`**

- Remove the OPEN `FALSE POSITIVE` Case split block (`case_manager.py:737-750`) while preserving `CLOSED` FP Case `reopened_from_case_id` linking (`case_manager.py:752-755`).
- Initialize `"findings": []`, `"next_finding_seq": 0`, `"pending_finding_queue": []` on new Cases; backfill existing Cases via `ensure_case_findings(active_case, format_ts_fn=_format_ts)` before ingesting.
- Replace inline flat `inc_alerts` / `pending_slm_reason` / `should_call_slm` decision block (`case_manager.py:905-1049`) by calling `ingest_alert_into_findings(active_case, audit_rec, ts, is_new_case=is_new_case, is_malicious_redrop=is_malicious_redrop, format_ts_fn=_format_ts)` (recomputing `active_case["features"]` via `compute_case_features(active_case, src_ip=src_ip if domain == "NETWORK" else None, now_ts=ts)`), and return `finding_id`, `finding_key`, `is_new_finding`, `finding` alongside all existing return keys.
- In `finalize_case_analysis`: add `finding_id: Optional[str] = None, reset_case_replay: bool = False`, call `ensure_case_findings`, resolve target `finding_id` cleanly (explicit -> matching `alert_id` -> `file_path`/`primary_hash` match -> `derive_finding_key` match -> primary/last Finding fallback), delegate to `record_finding_analysis`, then run `actions_taken`, `evaluate_and_escalate_severity(..., allow_downgrade=reset_verdict_history)`, `correlate_cross_domain_cases`, `sync_case_decisions`, `_recompute_case_stats`, `save_persistent_state`.
- Update `ensure_all_case_alert_ids`, `get_alert_by_id`, `update_alert_metadata`, and `_enrich_alert_view` to include `finding_id`/`finding_key` and sync alert edits to `finding["alerts"]`.

- [ ] **Step 4: Run test & existing Case/FIM tests to verify they pass**

Run: `python3 -m unittest tests/test_finding_case_manager.py tests/test_fim_noise_and_bias_fixes.py tests/test_fim_and_ti_pipeline.py tests/test_room_multi_case_decisions.py -v`
Expected: PASS (`OK`, 0 failures).

- [ ] **Step 5: Commit**

```bash
git add agent/core/case_manager.py tests/test_finding_case_manager.py
git commit -m "feat(case-manager): integrate finding_engine Adapter and keep OPEN FP Cases open"
```

---

### Task 3: Monotonic `ISOLATED (LOCKED)` Guard (2A) & Scoped Execution Evidence (1A)

**Files:**
- Modify: `agent/tools/wazuh_tools.py:210-276`
- Modify: `agent/core/safety_gate.py:558-577`
- Modify: `agent/core/controller.py:441-456,488-495,977-1026`
- Test: `tests/test_finding_containment_guards.py`

**Interfaces:**
- Consumes: `core.safety_gate.ISOLATED_STATES`, `finding["finding_key"]`, `finding["alerts"]`.
- Produces:
  - `wazuh_tools.execute_phase1_fast_containment(...) -> dict` adds `"was_already_locked": bool`; when `existing.get("isolation_status", "").strip().upper() == "ISOLATED (LOCKED)"`, still runs process kill + `!quarantine-file`, skips `temp-isolate`, preserves `isolation_status = "ISOLATED (LOCKED)"` & `phase = existing.get("phase") or "PHASE_2_LOCKED"`.
  - `safety_gate.evaluate_llm_action_safety(fn_name, fn_args, safety_ctx)` denies `action == "release_isolation"` with `"GRD_MONOTONIC_ISOLATION_LOCK"` whenever host `iso_status == "ISOLATED (LOCKED)"`.
  - `controller._case_has_execution_evidence(case_obj: dict, target_finding: Optional[dict] = None, *, allow_sibling_ep_proc: bool = False) -> bool`: inspects only `target_finding` when supplied, plus active (`status == "OPEN"`) sibling `EP_PROC:` Findings **if and only if** `allow_sibling_ep_proc=True` (never cross-taints `EP_FILE:` siblings).

- [ ] **Step 1: Write failing tests in `tests/test_finding_containment_guards.py`**

```python
import os, sys, unittest
from unittest.mock import patch

os.environ["SOC_DISABLE_STATE_PERSISTENCE"] = "1"
AGENT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "agent"))
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

from core.controller import _case_has_execution_evidence, run_agent_loop
from core.safety_gate import evaluate_llm_action_safety, reset_safety_rate_limits
from tools.base import TOOLS_MAP
from tools.wazuh_tools import execute_phase1_fast_containment
from web.state import STATE


class TestFindingContainmentGuards(unittest.TestCase):
    def setUp(self):
        reset_safety_rate_limits()
        STATE["cases"] = []
        STATE["endpoint_containment"] = {}
        STATE["guardrail_events"] = []

    def test_monotonic_isolated_locked_survives_phase1_safety_gate_and_phase2(self):
        STATE["endpoint_containment"]["003"] = {"agent_id": "003", "victim_ip": "192.168.45.17", "phase": "PHASE_2_LOCKED", "isolation_status": "ISOLATED (LOCKED)", "quarantined_files": [r"c:\users\victim2\downloads\first.exe"]}
        with patch("tools.wazuh_tools.validate_target_agent", return_value=(True, "003")), \
             patch("tools.wazuh_tools.validate_quarantine_path", return_value=(True, r"c:\users\victim2\downloads\second.exe")), \
             patch("tools.wazuh_tools.dispatch_wazuh_ar", return_value=(True, "OK")) as mock_ar, \
             patch("tools.wazuh_tools.save_persistent_state"):
            res = execute_phase1_fast_containment(agent_id="003", victim_ip="192.168.45.17", file_path=r"c:\users\victim2\downloads\second.exe", case_id="CASE-0001")
        self.assertTrue(res["was_already_locked"])
        self.assertEqual(STATE["endpoint_containment"]["003"]["isolation_status"], "ISOLATED (LOCKED)")
        self.assertIn(r"c:\users\victim2\downloads\second.exe", STATE["endpoint_containment"]["003"]["quarantined_files"])
        self.assertFalse(any(c.args[1] == "!isolate-endpoint" for c in mock_ar.call_args_list))

        allowed, _ = evaluate_llm_action_safety("tool_wazuh_endpoint_response", {"agent_id": "003", "action": "release_isolation", "file_path": r"c:\users\victim2\downloads\second.exe"}, {"case_id": "CASE-0001", "phase1_executed": True})
        self.assertFalse(allowed)
        self.assertEqual(STATE["guardrail_events"][0]["rule_code"], "GRD_MONOTONIC_ISOLATION_LOCK")

        with patch("core.controller.tool_check_file_hash", return_value="[TI Hash] CIRCL KnownMalicious. Verdict: MALICIOUS"), \
             patch("core.controller.validate_target_agent", return_value=(True, "003")), \
             patch("core.controller.dispatch_wazuh_ar", return_value=(True, "OK")), \
             patch("core.controller.tool_wazuh_endpoint_response") as mock_ep, \
             patch.dict(TOOLS_MAP, {"tool_wazuh_endpoint_response": mock_ep}), \
             patch("core.controller.call_ollama", return_value={"message": {"role": "assistant", "content": '{"verdict": "TRUE POSITIVE", "mitre": ["T1204"], "threat_intelligence": "MALICIOUS", "reasoning": "Locked check"}'}}), \
             patch("core.controller.save_persistent_state"), patch("core.case_manager.save_persistent_state"):
            run_agent_loop({"source": "Wazuh FIM (syscheck)", "rule_id": "554", "level": 5, "title": "File added.", "agent": "victim-windows-10", "agent_id": "003", "src_ip": "unknown", "victim_ip": "192.168.45.17", "file_path": r"c:\users\victim2\downloads\third.exe", "event_type": "added", "primary_hash": "d" * 64})
        self.assertEqual(STATE["endpoint_containment"]["003"]["isolation_status"], "ISOLATED (LOCKED)")
        self.assertFalse(any((c.kwargs.get("action") == "release_isolation") for c in mock_ep.call_args_list))

    def test_scoped_execution_evidence_1a_allows_open_ep_proc_only_for_malicious_target(self):
        case = {
            "findings": [
                {"id": "F-PROC", "finding_key": "EP_PROC:powershell.exe:92057", "status": "OPEN", "process_name": "powershell.exe", "alerts": [{"rule_id": "92057", "process_name": "powershell.exe", "title": "Suspicious PowerShell"}]},
                {"id": "F-FILE-1", "finding_key": "EP_FILE:/tmp/drop1", "status": "OPEN", "alerts": [{"rule_id": "554", "file_path": "/tmp/drop1", "title": "File added."}]},
                {"id": "F-FILE-2", "finding_key": "EP_FILE:/tmp/ls", "status": "OPEN", "alerts": [{"rule_id": "554", "file_path": "/tmp/ls", "title": "File added."}]},
            ]
        }
        self.assertFalse(_case_has_execution_evidence(case, case["findings"][2], allow_sibling_ep_proc=False))
        self.assertTrue(_case_has_execution_evidence(case, case["findings"][1], allow_sibling_ep_proc=True))
        # Sibling EP_FILE never cross-taints another EP_FILE even when allow_sibling_ep_proc=True
        case_file_only = {"findings": [{"id": "F-A", "finding_key": "EP_FILE:/tmp/a", "status": "OPEN", "alerts": [{"full_log": "execve"}]}, case["findings"][2]]}
        self.assertFalse(_case_has_execution_evidence(case_file_only, case_file_only["findings"][1], allow_sibling_ep_proc=True))
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests/test_finding_containment_guards.py -v`
Expected: FAIL (`KeyError: 'was_already_locked'` / `TypeError: _case_has_execution_evidence() got unexpected keyword argument`).

- [ ] **Step 3: Implement 2A and 1A guards in `wazuh_tools.py`, `safety_gate.py`, and `controller.py`**

- In `agent/tools/wazuh_tools.py:221-276`: inspect `was_locked = str(existing.get("isolation_status") or "").strip().upper() == "ISOLATED (LOCKED)"`; if `was_locked`, skip `!isolate-endpoint` dispatch, keep `isolation_status = "ISOLATED (LOCKED)"` and `phase = existing.get("phase") or "PHASE_2_LOCKED"`, keep locked badge text, and return `"was_already_locked": True`.
- In `agent/core/safety_gate.py:558-577`: before checking `phase1_executed`, if `act == "release_isolation"` and `iso_status == "ISOLATED (LOCKED)"`, record `"GRD_MONOTONIC_ISOLATION_LOCK"` and return `(False, reason)`.
- In `agent/core/controller.py`:
  - Update `_case_has_execution_evidence(case_obj, target_finding=None, *, allow_sibling_ep_proc=False)` to scan `target_finding["alerts"]` + `target_finding["process_name"]` when `target_finding` is provided, plus active (`status == "OPEN"`) sibling `EP_PROC:` Findings only when `allow_sibling_ep_proc=True`.
  - In `_execute_case_analysis_step`: resolve `target_finding` from `case_obj` early, compute `has_exec_initial = _case_has_execution_evidence(case_obj, target_finding, allow_sibling_ep_proc=False)` for pre-LLM `is_pure_static_fim`, then recompute `has_exec_final = _case_has_execution_evidence(case_obj, target_finding, allow_sibling_ep_proc=(is_malicious_ti or verdict == "TRUE POSITIVE"))` before Phase 2; inside Phase 2 fallback (`L977-1019`), check `host_locked = str(((STATE.get("endpoint_containment") or {}).get(agent_id) or {}).get("isolation_status") or "").strip().upper() == "ISOLATED (LOCKED)"` and keep/preserve lock instead of calling `release_isolation`.

- [ ] **Step 4: Run containment guard and FIM safety tests**

Run: `python3 -m unittest tests/test_finding_containment_guards.py tests/test_fim_noise_and_bias_fixes.py -v`
Expected: PASS (`OK`, 0 failures).

- [ ] **Step 5: Commit**

```bash
git add agent/tools/wazuh_tools.py agent/core/safety_gate.py agent/core/controller.py tests/test_finding_containment_guards.py
git commit -m "feat(security): add monotonic ISOLATED (LOCKED) and scoped 1A execution guards"
```

---

### Task 4: Controller Per-Finding Loop, Queue Drainage, Live `has_blocked_ip` (3A), and Replay

**Files:**
- Modify: `agent/core/controller.py:176-281,306-440,459-1125`
- Modify: `tests/test_case_features_and_mitre.py:305-315`
- Modify: `tests/test_tailer_and_replay_reliability.py:270-282`
- Test: `tests/test_finding_controller_and_replay.py`

**Interfaces:**
- Consumes: `core.finding_engine.{dequeue_next_pending_finding, ensure_case_findings, get_pending_finding_queue_max, select_findings_for_replay}`, `core.case_manager.{ingest_alert_into_case, finalize_case_analysis}`.
- Produces:
  - `try_start_case_replay(case_id: str, finding_id: Optional[str] = None) -> Tuple[bool, bool, str]` and `replay_case_alerts(case_id: str, finding_id: Optional[str] = None) -> int`.
  - `_is_pure_blocked_l3_l4_network_evidence(alert_summary, case_obj, finding_obj=None) -> bool` and `_check_mitre_feature_consistency(..., finding_obj=None) -> Optional[str]` scoped to `finding_obj` when provided.
  - Per-Finding SLM loop (`_target_finding_id`, `_reset_case_replay`, `_followup_depth`), `has_blocked_ip = False` initially (3A), queue drainage in `finally` + legacy `pending_slm_reason` fallback.

- [ ] **Step 1: Write failing tests in `tests/test_finding_controller_and_replay.py`**

```python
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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests/test_finding_controller_and_replay.py -v`
Expected: FAIL (`TypeError: replay_case_alerts() got an unexpected keyword argument 'finding_id'` / `case_obj["verdict"] == "TRUE POSITIVE"` from blocked-IP pre-seed).

- [ ] **Step 3: Implement controller per-Finding flow, queue drain, 3A, Replay, and update 2 legacy test assertions**

- In `agent/core/controller.py`:
  - Update `_is_pure_blocked_l3_l4_network_evidence` and `_check_mitre_feature_consistency` to take `finding_obj=None` and prefer `finding_obj["alerts"]` over flat `case_obj["incident_alerts"]`.
  - In `run_agent_loop`: pass `_target_finding_id`, `_reset_case_replay`, `_followup_depth`; in `finally`, always set `is_analyzing = False` (unless `managed_by_replay`), pop `next_item = dequeue_next_pending_finding(case_obj)` first AND `legacy_pending_reason = case_obj.pop("pending_slm_reason", None)` (re-mirror remaining queue head into `pending_slm_reason` if queue still non-empty). For non-manual-replay runs with `_followup_depth < max(1, get_pending_finding_queue_max())`, enqueue background thread from `next_item` (stamping `_target_finding_id`, `_followup_slm=True`, `_followup_reason`, `_pending_mitre_refresh`, `_followup_depth + 1`), or fall back to `legacy_pending_reason` / `slm_calls == 0` when `next_item is None` and `not _followup_slm`.
  - In `_execute_case_analysis_step`: pop internal `_target_finding_id`, `_reset_case_replay`, `_followup_depth`, `_pending_mitre_refresh` from `prompt_payload`; compute `finding_features` using `target_finding` (`src_ip` only for `NET_FW:100101` / rule `100101`); set `has_blocked_ip = False` (3A — removed `blocked_ips` pre-seed); pass `finding_id=target_finding["id"]` and `reset_case_replay=reset_case_replay` into `finalize_case_analysis`; stamp `"finding_id"` and `"finding_key"` onto `STATE["decisions"]` item.
  - Update `try_start_case_replay(case_id: str, finding_id: Optional[str] = None)` and `replay_case_alerts(case_id: str, finding_id: Optional[str] = None)`: run `ensure_case_findings`, validate `finding_id` if given (`return False, False, ...` if missing), call `select_findings_for_replay`, set `_reset_verdict_history=True`, `_reset_case_replay=(finding_id is None and idx == 0)`, and `_target_finding_id=item["finding_id"]`.
- Update `tests/test_case_features_and_mitre.py:312`: check `self.assertIn(STATE["decisions"][0]["summary"], case_obj["summary"])` (matches multi-Finding Rollup digest while keeping the Case-summary check strict).
- Update `tests/test_tailer_and_replay_reliability.py:277`: change `self.assertGreaterEqual(len(execution_order), 4)` to `self.assertEqual(execution_order, ["live_enter", "live_exit", "replay_enter"])` (matching Cách 2 same-Finding merge + 1 representative Alert per Finding in Spec 6.7).

- [ ] **Step 4: Run controller, MITRE, and replay suites**

Run: `python3 -m unittest tests/test_finding_controller_and_replay.py tests/test_case_features_and_mitre.py tests/test_tailer_and_replay_reliability.py tests/test_fim_and_ti_pipeline.py -v`
Expected: PASS (`OK`, 0 failures).

- [ ] **Step 5: Commit**

```bash
git add agent/core/controller.py tests/test_finding_controller_and_replay.py tests/test_case_features_and_mitre.py tests/test_tailer_and_replay_reliability.py
git commit -m "feat(controller): per-finding SLM loop, queue drain, live has_blocked_ip, and replay"
```

---

### Task 5: Persistent State Backfill, Scoped Memory Context, and Additive HTTP API

**Files:**
- Modify: `agent/web/state.py:160-171,246-328`
- Modify: `agent/core/controller.py:603-610` (pass `finding_id=target_finding_id` to `get_agent_memory_context`)
- Modify: `agent/web/routes.py:47-92,165-171`
- Test: `tests/test_finding_api_and_backfill.py`

**Interfaces:**
- Consumes: `core.finding_engine.ensure_case_findings`, `core.case_manager.{get_case_by_id, _CASE_LOCK}`, `core.controller.try_start_case_replay`.
- Produces:
  - `state.load_persistent_state(...) -> bool`: calls `ensure_case_findings(c, format_ts_fn=format_vn_time)` on each restored Case.
  - `state.get_agent_memory_context(..., finding_id: Optional[str] = None) -> str`: injects scoped Finding Feature Snapshot + compact `[Sibling Findings Summary]` when multiple Findings exist, instructing AI not to inherit sibling verdicts.
  - `routes.py`:
    - `GET /api/cases/{case_id}/findings` -> `{"success": True, "case_id": case_id, "findings": [...], "pending_finding_queue": [...], "total": N}` (or `{"success": False, ...}` if Case missing).
    - `POST /api/cases/{case_id}/replay` -> `def replay_case(case_id: str, payload: Optional[dict] = Body(default=None)):` (`body = payload if isinstance(payload, dict) else {}`), forwarding optional `finding_id`.
    - `POST /api/cases/{case_id}/findings/{finding_id}/replay` -> calls `try_start_case_replay(case_id, finding_id=finding_id)`.

- [ ] **Step 1: Write failing tests in `tests/test_finding_api_and_backfill.py`**

```python
import json, os, sys, tempfile, types, unittest
from unittest.mock import patch

os.environ["SOC_DISABLE_STATE_PERSISTENCE"] = "1"
AGENT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "agent"))
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

from core.case_manager import finalize_case_analysis, ingest_alert_into_case
from web.state import STATE, get_agent_memory_context, load_persistent_state


def _import_route(name: str):
    try:
        import web.routes as routes_mod
        return getattr(routes_mod, name)
    except ImportError:
        fake_fastapi = types.ModuleType("fastapi")
        class _FakeRouter:
            def _dec(self, *a, **kw):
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

    def test_load_persistent_state_backfills_legacy_case_idempotently(self):
        legacy_payload = {
            "cases": [{
                "id": "CASE-0085", "domain": "NETWORK", "src_ip": "192.168.63.148", "status": "OPEN",
                "verdict": "TRUE POSITIVE", "mitre_tags": ["T1046 - Network Service Discovery"],
                "seen_mitre_ids": ["T1046"], "slm_calls": 1, "summary": "Legacy Nmap",
                "incident_alerts": [{"alert_id": "CASE-0085-A0001", "rule_id": "100101", "level": 7, "title": "pfSense", "captured_at_ts": 1794670455.0}],
            }]
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(legacy_payload, tf)
            tmp_path = tf.name
        try:
            self.assertTrue(load_persistent_state(tmp_path))
            self.assertEqual(len(STATE["cases"][0]["findings"]), 1)
            self.assertEqual(STATE["cases"][0]["findings"][0]["verdict"], "TRUE POSITIVE")
        finally:
            os.unlink(tmp_path)

    def test_memory_context_and_findings_http_routes(self):
        with patch("core.case_manager.save_persistent_state"):
            r1 = ingest_alert_into_case({"source": "pfSense", "rule_id": "100101", "level": 7, "title": "pfSense", "src_ip": "192.168.63.148", "victim_ip": "192.168.214.10"}, now_ts=100.0)
            r2 = ingest_alert_into_case({"source": "pfSense / Suricata Syslog", "rule_id": "100200", "level": 12, "title": "Suricata NIDS: ET EXPLOIT SQLi", "src_ip": "192.168.63.148", "victim_ip": "192.168.214.10"}, now_ts=110.0)
            cid = r1["case"]["id"]
            finalize_case_analysis(cid, verdict="TRUE POSITIVE", mitre_tags=["T1046 - Network Service Discovery"], summary_text="Scan", finding_id=r1["finding_id"])
        mem = get_agent_memory_context(src_ip="192.168.63.148", case_id=cid, finding_id=r2["finding_id"])
        self.assertIn("[Sibling Findings Summary]", mem)
        get_findings_route = _import_route("get_case_findings")
        replay_case_route = _import_route("replay_case")
        replay_finding_route = _import_route("replay_case_finding")
        res = get_findings_route(cid)
        self.assertTrue(res["success"])
        self.assertEqual(res["total"], 2)
        self.assertFalse(get_findings_route("CASE-MISSING")["success"])
        with patch("core.controller.try_start_case_replay", return_value=(True, False, "OK")) as mock_replay:
            self.assertTrue(replay_case_route(cid)["success"])
            mock_replay.assert_called_with(cid, finding_id=None)
            self.assertTrue(replay_case_route(cid, {"finding_id": r2["finding_id"]})["success"])
            mock_replay.assert_called_with(cid, finding_id=r2["finding_id"])
            self.assertTrue(replay_finding_route(cid, r2["finding_id"])["success"])
            mock_replay.assert_called_with(cid, finding_id=r2["finding_id"])
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests/test_finding_api_and_backfill.py -v`
Expected: FAIL (`KeyError: 'findings'` / `AttributeError: module 'web.routes' has no attribute 'get_case_findings'`).

- [ ] **Step 3: Implement `state.py` backfill & memory context, `controller.py` `finding_id` passthrough, and `routes.py` endpoints**

- In `agent/web/state.py`:
  - Import `ensure_case_findings` from `core.finding_engine` (no circular import since `finding_engine.py` does not import `web.state`) and run `ensure_case_findings(c, format_ts_fn=format_vn_time)` inside `load_persistent_state`.
  - Add `finding_id: Optional[str] = None` to `get_agent_memory_context(...)`; compute features against the matching Finding when present (falling back to `active_case`), and append a compact `- [Sibling Findings Summary] ...` line when `len(active_case.get("findings") or []) > 1` with explicit non-inheritance warning.
- In `agent/core/controller.py:603-610`: pass `finding_id=target_finding_id` to `get_agent_memory_context`.
- In `agent/web/routes.py`:
  - Call `ensure_case_findings` before reading Findings; add `@router.get("/api/cases/{case_id}/findings")` -> `get_case_findings(case_id: str)`.
  - Update `def replay_case(case_id: str, payload: Optional[dict] = Body(default=None)):` cleanly supporting optional JSON body `{"finding_id": ...}` as well as 1-arg test calls.
  - Add `@router.post("/api/cases/{case_id}/findings/{finding_id}/replay")` -> `replay_case_finding(case_id: str, finding_id: str)`.

- [ ] **Step 4: Run full test suite & check untouched files invariant**

Run: `python3 -m unittest discover -s /home/oem/mini-soc-docker/tests -p "test_*.py" -v`
Expected: ALL tests pass (`OK`, 0 failures, 0 errors).

Run: `git diff -- agent/web/static/js/modules/cases.js agent/web/static/index.html configs/wazuh/local_rules.xml`
Expected: empty output (no unintended UI or Wazuh rule modifications).

- [ ] **Step 5: Commit**

```bash
git add agent/web/state.py agent/web/routes.py agent/core/controller.py tests/test_finding_api_and_backfill.py
git commit -m "feat(api): add Finding backfill, scoped memory context, and /findings routes"
```
