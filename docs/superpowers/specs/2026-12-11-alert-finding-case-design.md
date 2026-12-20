# Design Specification: `Alert -> Finding -> Case` Architecture (`finding_engine`)

**Date:** 2026-12-11
**Status:** Ready for User Approval (Builder Check resolved)
**Scope:** Backend core & HTTP API (`cases.js` Web UI unchanged for this phase)
**Aligned Glossary:** [`GLOSSARY.md`](../../../GLOSSARY.md)

---

## 1. Intent & Why

Today [`agent/core/case_manager.py`](../../../agent/core/case_manager.py) flattens all Alerts matching `NET:<src_ip>` or `EP:<agent_id>` into a single undifferentiated bucket (`case["incident_alerts"]` capped at 200 items with FIFO `pop(0)` eviction). That flat model creates three structural defects that our recent `case_features.py` patch alone cannot fix:

1. **Verdict & MITRE contamination (TP/FP blending):** A benign host event (`FALSE POSITIVE`) and an unrelated malware binary (`TRUE POSITIVE`) on the same Endpoint share a single `Case` summary, `ti_entries`, and `mitre_tags`. Furthermore, AI re-analysis on an Endpoint event sees prior siblings in the same flat buffer unless manually prompted otherwise.
2. **Post-`TRUE POSITIVE` blind spot for new attack vectors:** [`ingest_alert_into_case`](../../../agent/core/case_manager.py) gates `has_new_signature` with `verdict != "TRUE POSITIVE"`. If an attacker runs a port scan (`100101` → `TRUE POSITIVE`) and then sends an application-layer Suricata exploit (`100200` SQLi/RCE), the Case ignores the new attack vector completely.
3. **Flood eviction & single-slot overwrite (`pending_slm_reason`):** During a high-rate flood (`nmap -sS`, >200 alerts), `incident_alerts.pop(0)` evicts earlier Alerts from other behaviors, while `pending_slm_reason` stores only one string and follow-up re-analysis pops only `incident_alerts[-1]`, losing distinct Alerts that arrived mid-analysis.

Introducing **Finding** as a first-class entity between **Alert** and **Case** resolves all three defects while preserving existing Case-level correlation (`INC-xxxx`), Contingency Room enforcement, and the current Web UI.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- Implement the three-tier model **`Alert -> Finding -> Case`** (feeding existing **`Parent Incident`** correlation) inside a pure **deep module** [`agent/core/finding_engine.py`](../../../agent/core/finding_engine.py) positioned at the seam directly behind [`case_manager.py`](../../../agent/core/case_manager.py).
- Keep the formal 4-level **Verdict** scale (`TRUE POSITIVE` > `SUSPICIOUS` > `UNKNOWN` > `FALSE POSITIVE`) aligned with [`GLOSSARY.md`](../../../GLOSSARY.md).
- Group `ENDPOINT` Alerts using **Cách 2**: normalize artifact keys by `file_path` first (so Sysmon FileCreate `92203` and FIM `554`/`550` targeting the same file share one **Finding** with full process + hash context), then non-empty `primary_hash`, then `process_name`, then `rule_id`.
- Isolate Alert floods per Finding, project a fair bounded summary into `case["incident_alerts"]`, and queue concurrent unanalyzed Findings in a bounded priority **Pending Finding Queue**.
- Compute deterministic **Finding Rollup** onto `Case` top-level fields (`verdict`, `mitre_tags`, `seen_mitre_ids`, `ti_summary`, `summary`, `severity`, `features`), excluding `FALSE POSITIVE` Findings' MITRE tags from Case-level `mitre_tags`.
- Support both Case-level and single-Finding **Manual Replay**, plus read APIs exposing `findings` (Scope Level 3: backend + API only; `cases.js` UI untouched).
- Lazily and idempotently backfill legacy Cases loaded from `soc_state.json`.
- Preserve 100% compatibility with all existing API callers (`routes.py`, `contingency_room.py`, `state.py`) and preserve existing security/noise contracts (empty-file FIM bypass and legacy test compatibility mirrors; note one flat-Case multi-Finding summary assertion in `tests/test_case_features_and_mitre.py` will be updated for the new per-Finding digest).

### Non-Goals
- Modifying frontend JS/HTML (`agent/web/static/js/modules/cases.js`, `index.html`) — deferred to a later UI phase.
- Introducing an external database or ORM; persistence remains atomic JSON (`soc_state.json`).
- Changing Wazuh `configs/wazuh/local_rules.xml`, Suricata `100200` ingestion rules, or Active Response binaries (`client-settings/`).
- Changing the 5 AI-decision principles: code computes neutral **Feature Snapshots** only, AI selects MITRE labels, and cross-check flags contradictions without overwriting AI choices.

### Anti-Goals
- Turning `finding_engine.py` into a shallow pass-through wrapper or leaking global `STATE`, `_CASE_LOCK`, disk I/O, or HTTP concerns into its implementation.
- Unbounded LLM re-analysis under Alert floods or duplicate AI calls for identical repeated Alerts inside the same Finding.
- Breaking `list_all_alerts`, `get_alert_by_id`, `update_alert_metadata`, `correlate_cross_domain_cases`, or `sync_case_decisions`.

---

## 3. Constraints & Configuration

All limits and thresholds MUST read from environment variables with safe defaults (matching project rules and native Python stack — zero LangChain/CrewAI/AutoGen/LiteLLM):

| Env Variable | Default | Purpose |
| :--- | :--- | :--- |
| `SOC_MAX_FINDINGS_PER_CASE` | `50` | Maximum Findings retained per Case before bounded eviction |
| `SOC_MAX_ALERTS_PER_FINDING` | `50` | Maximum Alerts stored inside one Finding (`first + newest N-1`) |
| `SOC_PENDING_FINDING_QUEUE_MAX` | `5` | Maximum queued Findings in `case["pending_finding_queue"]` |
| `SOC_CASE_REPLAY_MAX_FINDINGS` | `5` | Maximum prioritized Findings re-analyzed on Case-level Manual Replay |
| `SOC_CASE_ALERT_PROJECTION_CAP` | `200` | Maximum projected Alerts in `case["incident_alerts"]` (legacy-compatible) |
| Existing `SOC_FEATURE_*`, `SOC_CROSSCHECK_*`, `SOC_COALESCE_*` | unchanged | Evaluated per target Finding/Case using `case_features.py` |

Runtime invariants:
- `Finding`-ingest operations run under existing `_CASE_LOCK` inside `case_manager.py`.
- AI execution & Manual Replay per Case remain serialized under `_get_case_exec_lock(case_id)` in `controller.py`.
- Manual Replay MUST remain strictly read-only (`READ_ONLY_TOOLS` enforced; no firewall blocks or endpoint AR mutations).

---

## 4. Approaches Considered (Applying `codebase-design`)

Using the shared vocabulary (**Module**, **Interface**, **Implementation**, **Depth**, **Seam**, **Adapter**, **Leverage**, **Locality**):

| Approach | Design Summary | Trade-offs | Decision |
| :--- | :--- | :--- | :--- |
| **1. Pure Deep Module `finding_engine.py` behind `case_manager.py`** | Encapsulate `finding_key` derivation, bounded per-Finding storage, **Pending Finding Queue**, **Finding Rollup**, legacy backfill, and replay selection behind a 6-function pure Python Interface operating on plain dicts (`case`, `alert_rec`), with zero global `STATE` or I/O imports. | Requires maintaining projected `case["incident_alerts"]` synchronized with `finding["alerts"]`, but hides that complexity completely inside the Implementation. Maximizes **Depth**, **Locality**, and unit **Testability** without `STATE`/lock mocks. | **Selected** |
| **2. Inline inside `case_manager.py`** | Add Finding dicts, queue, and rollup helpers directly into [`case_manager.py`](../../../agent/core/case_manager.py) (currently 1,818 lines). | Touches one fewer file, but bloats `case_manager.py` past 2,300 lines, mixes orchestration/persistence/rooms with Finding state transitions, destroys **Locality**, and forces Finding unit tests through global `STATE` and locks. | **Rejected** |
| **3. Top-level `STATE["findings"]` table** | Store Findings alongside `STATE["cases"]` and `STATE["parent_incidents"]`, joined by `case_id`. | Enables bare `/api/findings/{id}` lookup, but duplicates `soc_state.json` persistence, requires orphan garbage collection when Cases rotate out (`MAX_STORED_CASES = 100`), and complicates `GET /api/cases` serialization. | **Rejected** |

---

## 5. Module Interface & Architecture

### 5.1 Dependency Seam Diagram

```mermaid
flowchart LR
    T["tailers.py"] --> CM["case_manager.py (STATE, Locks, Persistence, INC Rollup)"]
    CTRL["controller.py (Coalesce, LLM Loop, Cross-Check, SOAR)"] --> CM
    ROUTES["web/routes.py (HTTP Endpoints)"] --> CM
    STATEPY["web/state.py (load_persistent_state, Memory)"] --> FE
    CM -->|"Seam: 6-function pure Interface"| FE["finding_engine.py (Deep Module: Key, Queue, Caps, Rollup, Backfill)"]
    FE --> CF["case_features.py (Stdlib Neutral Telemetry)"]
    FE --> PR["parsers.py (MITRE Normalization, Rank Helpers)"]
```

- `finding_engine.py` accepts plain `case: dict` and `alert_rec: dict` inputs plus optional injected pure helpers (`live_features_fn`, `format_ts_fn`) and returns deterministic dicts/lists — never importing `web.state`, `threading`, or disk I/O.
- `case_manager.py` acts as the stateful **Adapter** owning `STATE`, `_CASE_LOCK`, persistence, and `correlate_cross_domain_cases`.

### 5.2 Public Interface of `agent/core/finding_engine.py`

1. `derive_finding_key(domain: str, alert: dict) -> tuple[str, str, str]`
   Returns `(finding_key, human_title, key_kind)` deterministically from Domain + Alert fields.
2. `ingest_alert_into_findings(case: dict, alert_rec: dict, ts: float, *, live_features_fn=None, format_ts_fn=None) -> dict`
   Creates/updates the target Finding, appends `alert_rec` (`alert_id`, `finding_id`, `finding_key`) with bounded buffer retention, updates projected `case["incident_alerts"]` fairly, computes Finding & Case Feature Snapshots, updates the **Pending Finding Queue** when AI analysis is needed/busy, and returns:
   `{"finding": fnd, "is_new_finding": bool, "should_call_slm": bool, "reason": str, "novelty_reasons": list[str], "queued": bool}`.
3. `dequeue_next_pending_finding(case: dict) -> Optional[dict]`
   Pops and returns the highest-priority pending Finding entry (`{"finding_id", "finding_key", "reason", "alert_snapshot", "pending_mitre_refresh"}`) when the Case execution lock finishes an AI turn. Returns `None` if queue is empty.
4. `record_finding_analysis(case: dict, finding_id: str, analysis_result: dict, *, now_ts: Optional[float] = None, format_ts_fn=None) -> dict`
   Updates that Finding's `verdict`, `mitre_tags`, `seen_mitre_ids`, `ti_entries`/`ti_summary`, `summary`, `last_slm_features`, `feature_crosscheck_warning`, `slm_calls`, stamps matching Alert(s), triggers **Finding Rollup** onto `case`, and returns updated `case`.
5. `ensure_case_findings(case: dict, *, live_features_fn=None, format_ts_fn=None) -> dict`
   Idempotently constructs/repairs `case["findings"]` and links `finding_id`/`finding_key` on `incident_alerts` for legacy `soc_state.json` Cases without losing existing Verdicts, MITRE tags, or summaries.
6. `select_findings_for_replay(case: dict, finding_id: Optional[str] = None, max_findings: Optional[int] = None) -> list[dict]`
   If `finding_id` is provided, locates that Finding and returns a single target replay task (`representative_alert` + `finding_id`); otherwise prioritizes up to `SOC_CASE_REPLAY_MAX_FINDINGS` representative Findings across the Case (highest severity/verdict first, then recent).

---

## 6. Detailed Behavior & Data Model

### 6.1 Exact `finding_key` Rules

- **`NETWORK` Domain:**
  1. **Firewall L3/L4 blocks (`rule_id == "100101"` or `"filterlog"` in `full_log`):**
     - `finding_key = "NET_FW:100101"`
     - Groups all pfSense block Alerts for the Case's `src_ip` into one behavioral thread (`"pfSense Firewall Blocked Traffic"`), regardless of varying destination ports/victim IPs, preserving multi-port Feature Snapshot aggregation.
  2. **Suricata IDS signatures (`rule_id == "100200"` or normalized signature `sig_norm` present):**
     - `finding_key = f"NET_IDS:{sig_norm[:180]}"`
     - Each distinct Suricata signature (`SQLi`, `Nikto`, `Traversal`, `ET EXPLOIT`) becomes its own independent **Finding** and triggers AI investigation even when `Case.verdict == "TRUE POSITIVE"` (removing the old `verdict != "TRUE POSITIVE"` gate on `has_new_signature`).
  3. **Other Network rules:** `finding_key = f"NET_RULE:{rule_id or 'unknown'}"`.

- **`ENDPOINT` Domain (Approved Cách 2):**
  Compute normalized identifiers:
  - `norm_path`: from `alert.get("file_path")` (which already captures `syscheck.path` and Sysmon `win.eventdata.targetFilename` in `tailers.py`), normalized by stripping quotes/whitespace, converting `\` -> `/`, collapsing double slashes, and lowercasing (`c:/users/victim2/downloads/nc.exe`). If `full_log` lacks `file_path` explicitly on Sysmon `TargetFilename=...`, extract it cleanly.
  - `norm_hash`: lowercase normalized `primary_hash` if non-empty (`not is_empty_file_hash(h)`).
  - `norm_proc`: basename of `process_name` lowercased (e.g., `powershell.exe`), keeping full normalized path when basename would collide across distinct directories only if helpful *(Design Call: use normalized basename for system shells/interpreters paired with `rule_id`, avoiding spurious splits from minor casing differences)*.
  Derivation priority:
  1. If `norm_path`: `EP_FILE:{norm_path}` — automatically links Sysmon FileCreate (`92203`) and Wazuh FIM (`554`/`550`) for the same file into a single Finding, enriching it with both parent process/command and SHA-256.
  2. Else if `norm_hash`: `EP_HASH:{norm_hash}`.
  3. Else if `norm_proc`: `EP_PROC:{norm_proc}:{rule_id or '0'}` (e.g., `powershell.exe -EncodedCommand` Rule `92057` gets its own Finding while still correlated inside the same `EP:<agent_id>` Case).
  4. Else: `EP_RULE:{rule_id or 'unknown'}`.

### 6.2 Finding Schema (`case["findings"]`)

Each Case stores `findings: list[dict]` and `next_finding_seq: int`:

```json
{
  "id": "FND-0085-01",
  "finding_key": "NET_FW:100101",
  "domain": "NETWORK",
  "title": "pfSense firewall blocked traffic (rule 100101)",
  "rule_ids": ["100101"],
  "primary_hash": null,
  "file_path": null,
  "process_name": null,
  "process_id": null,
  "encoded_payload": null,
  "verdict": "TRUE POSITIVE",
  "verdict_history": ["TRUE POSITIVE"],
  "mitre_tags": ["T1046 - Network Service Discovery"],
  "seen_mitre_ids": ["T1046"],
  "ti_entries": [],
  "ti_summary": null,
  "summary": "...",
  "summary_verdict_rank": 4,
  "features": {},
  "last_slm_features": {},
  "feature_reanalysis_count": 0,
  "feature_crosscheck_warning": null,
  "alert_count": 118,
  "slm_calls": 1,
  "max_level": 7,
  "status": "OPEN",
  "is_malicious_redrop": false,
  "redrop_count": 0,
  "analysis_history": [],
  "alerts": [],
  "created_at": "08:12:47",
  "updated_at": "08:15:42",
  "created_at_ts": 1796951567.0,
  "last_alert_ts": 1796951742.9,
  "analyzed_at_ts": 1796951590.0
}
```

### 6.3 Flood Isolation & Fair Projection

1. **Per-Finding Alert Buffer (`SOC_MAX_ALERTS_PER_FINDING = 50`):**
   - Each Finding preserves its **first alert (`alerts[0]`, the opening context)** plus the **`N - 1` most recent Alerts** (`alerts[1]` is popped on overflow, keeping both origin context and newest evidence while bounding memory).
2. **Per-Case Finding Cap (`SOC_MAX_FINDINGS_PER_CASE = 50`):**
   - If a Case reaches 50 distinct Findings and a new `finding_key` arrives (flooding distinct paths/rules), evict the oldest Finding that is **not** currently queued/analyzing in preference order: `FALSE POSITIVE` -> `UNKNOWN` -> `SUSPICIOUS` -> oldest non-critical. Never evict a `TRUE POSITIVE` Finding if any lower-severity candidate exists.
3. **Fair Case Alert Projection (`case["incident_alerts"]`, cap `200`):**
   - `list_all_alerts`, `get_alert_by_id`, `filter_restored_case_alerts`, and existing Web UI/Contingency Room consumers read `case["incident_alerts"]`.
   - When appending a new `alert_rec` pushes `len(incident_alerts) > SOC_CASE_ALERT_PROJECTION_CAP`, instead of blind `pop(0)`, find the `finding_id` with the **highest number of projected Alerts in `incident_alerts` (`>= 2`)** and remove its oldest non-opening Alert (preferring index > 0 for that Finding); only fall back to oldest overall if every Finding has `<= 1` Alert.
   - **Result:** 1,000 firewall/flood packets in `FND-0085-01` can NEVER evict the single SQLi alert of `FND-0085-02` or clean check of `FND-0085-03`.
4. **`update_alert_metadata` sync:** Updating `note`, `tags`, or `triage_status` on an `alert_id` updates both the `incident_alerts` entry and the corresponding record inside `finding["alerts"]` (sharing dict identity or explicitly synced by `alert_id`). Also `get_alert_by_id` searches `finding["alerts"]` if an older `alert_id` was rotated out of `incident_alerts` projection.

### 6.4 Pending Finding Queue & Trigger Rules (Replacing Single-Slot `pending_slm_reason`)

When `ingest_alert_into_findings` runs inside `case_manager.py`:
- **Open FP Case Lifecycle & Empty-File Guard (Decision 4A):**
  - Keep **OPEN** `FALSE POSITIVE` Cases open and ingest subsequent anomalous alerts on the same host/source as new Findings inside that Case. Reserve auto-split + `reopened_from_case_id` strictly for **CLOSED** prior `FALSE POSITIVE` Cases (`status == "CLOSED"`).
  - Empty 0-byte FIM files (`is_empty_file_hash` with no `process_name` or execution alert) still create/update their isolated `EP_FILE` Finding record so the timeline stays complete, while keeping `should_call_slm = False` unless execution or non-empty hash novelty occurs.
  - Mirror active queued work into `case["pending_slm_reason"]` and sync external `slm_calls` overrides on entry for backwards-compatibility with legacy callers and tests.
- A Finding warrants AI evaluation (unless suppressed by the empty-file rule above) when **any** of these hold:
  1. `is_new_finding` (`slm_calls == 0`), OR
  2. Finding-local novelty occurred (`is_malicious_redrop`, new `rule_id`, new rule-native `mitre`, new non-empty `primary_hash`, new `process_name` / `encoded_payload`, higher `level`), OR
  3. Finding-local **Feature Growth** crossed `SOC_FEATURE_GROWTH_FACTOR` (and min absolute floor, capped by `SOC_MAX_FEATURE_REANALYSES` unless coalescing `case["is_coalescing"]` is active), OR
  4. Finding-local burst fallback when Finding `verdict in ("UNKNOWN", "SUSPICIOUS")`.
- **Concurrency & Queueing:**
  - If `case["is_analyzing"]` is **False**: immediately select this Finding to run on the caller's thread (`should_call_slm = True`, returning `finding_id = fnd["id"]` and updated alert payload).
  - If `case["is_analyzing"]` is **True** (another Finding in this Case is currently in Qwen): do **NOT** overwrite a single `pending_slm_reason`. Enqueue/merge into `case["pending_finding_queue"]` (max `SOC_PENDING_FINDING_QUEUE_MAX = 5`), deduplicated by `finding_id`.
  - **Priority score:**
    `score = (1000 if is_malicious_redrop else 0) + (500 if slm_calls == 0 else 0) + (max_level * 20) + (50 if has_feature_growth else 0)`
    (ties broken by earliest `enqueued_ts`). If full, drop the lowest-priority queued item only if the incoming Finding strictly outranks it.
  - Note: Preserve `is_coalescing` exclusion: if `case.get("is_coalescing")` is True and the incoming Alert targets the **same** Finding being coalesced (only feature-count growth, no new `finding_key`), do NOT enqueue a duplicate entry — coalescing naturally folds those ports into Run #1 (`slm_calls == 1`). If a **different** Finding arrives during coalescing (e.g., Suricata `100200` exploit during pfSense scan coalesce), DO enqueue that distinct Finding into `pending_finding_queue`!
- **Controller Drainage (`controller.py`):**
  - Replace the single `case_obj.pop("pending_slm_reason", None)` followup check in `run_agent_loop`'s `finally` block with `next_item = dequeue_next_pending_finding(case_obj)` (still guarding `slm_calls == 0` catchup if queue was empty).
  - Spawn the follow-up thread targeting that exact `next_item["finding_id"]` and `next_item["alert_snapshot"]` (setting `_target_finding_id`, `_followup_slm=True`, `_followup_reason`, `_pending_mitre_refresh`).
  - Keep `case_obj["is_analyzing"] = False` when handing off cleanly under `_get_case_exec_lock` so the follow-up runs sequentially without deadlocking.

### 6.5 Per-Finding Feature Snapshot, Cross-Check & Endpoint Phase Isolation

1. **Per-Finding Feature Snapshot:**
   - `compute_case_features(finding_obj, ...)` computes stats over **that Finding's** `alerts` (and live tracker when `finding_key == "NET_FW:100101"` or network source matches `rule_ids`).
   - `controller.py` passes **both** the Finding's `alert_summary` and its per-Finding `format_features_for_prompt(finding_features)` into Qwen's `user_prompt` (plus a compact read-only Case Summary line noting how many sibling Findings exist on the Case while explicitly instructing **independent judgment of the current Finding**).
   - Cross-check (`_check_mitre_feature_consistency`) checks `finding["mitre_tags"]` against **that Finding's** features & alerts (so a multi-port `NET_FW:100101` Finding enforces `T1046`-compatible L3/L4 consistency without affecting a sibling `NET_IDS:sqli` Finding or a clean Endpoint file Finding).
2. **Scoped Cross-Finding Execution Evidence (Decision 1A):**
   - `_case_has_execution_evidence` in `controller.py` checks **the target Finding** (`finding["alerts"]`, `finding["process_name"]`, plus same-`file_path` alerts already grouped under Cách 2) AND active (`status == "OPEN"`) sibling `EP_PROC` execution Findings **only when** the target `EP_FILE` Finding itself is malicious (`is_malicious_ti` or `verdict == "TRUE POSITIVE"`).
   - Sibling `EP_FILE` Findings never cross-taint each other, and clean/unknown `EP_FILE` Findings never inherit execution evidence from sibling `EP_PROC` Findings.
   - **Result:** Dropping `/tmp/ls` cleanly on Linux `002` creates its own `EP_FILE` Finding (`FALSE POSITIVE`) without escalating to `keep_isolated`, whereas a known malicious payload drop (e.g., EICAR/WannaCry) during an active malicious `EP_PROC` intrusion on the same host still correlates for containment (`keep_isolated`).
   - `controller.py`'s `sys.prompt` Rule 4 & Endpoint prompt stay crisp: evaluate **the target Finding**, return structured JSON (`verdict`, `mitre`, `threat_intelligence`, `reasoning`).
3. **Monotonic Host-Level `ISOLATED (LOCKED)` Guard (Decision 2A):**
   - Because `STATE["endpoint_containment"][agent_id]["isolation_status"]` is host-wide while Phase 1/2 runs per Finding, `"ISOLATED (LOCKED)"` MUST be monotonic across `agent/tools/wazuh_tools.py`, `agent/core/safety_gate.py`, and `agent/core/controller.py`.
   - When `isolation_status == "ISOLATED (LOCKED)"`: Phase 1 (`execute_phase1_fast_containment`) still executes file quarantine on a new malicious static Finding but MUST NOT overwrite `isolation_status` to `"TEMP_ISOLATED"`, `safety_gate.evaluate_llm_action_safety` MUST deny `release_isolation`, and Phase 2 fallback (`controller.py`) MUST NOT downgrade/release the host lock.
4. **Live Turn `has_blocked_ip` Scoping (Decision 3A):**
   - Remove pre-seeding `has_blocked_ip = True` from `STATE["stats"]["blocked_ips"]` in `controller.py`.
   - Set `has_blocked_ip = True` **only** when `tool_block_firewall_ip` succeeds during the current live Finding analysis turn (while post-LLM Deterministic SOAR still blocks and enforces `TRUE POSITIVE` on attack traffic).
   - **Result:** Secondary low-risk Findings (e.g., `ET INFO` on an IP blocked during an earlier attack Finding) and Manual Replays on already-blocked IPs are not forced to `TRUE POSITIVE`.

### 6.6 Deterministic Finding Rollup (`Case` Synthesis)

Whenever `record_finding_analysis` completes (or `ensure_case_findings` backfills):
1. **`case["verdict"]`:** Precedence rollup over analyzed Findings (`slm_calls > 0` or historical verdict present): `TRUE POSITIVE (4) > SUSPICIOUS (3) > UNKNOWN (2) > FALSE POSITIVE (1)` (`UNKNOWN` if none analyzed yet). Also syncs `case["verdict_history"]` cleanly from Finding verdicts in replay order.
2. **`case["mitre_tags"]` & `case["seen_mitre_ids"]`:**
   - Union of `mitre_tags` **ONLY from Findings whose `verdict != "FALSE POSITIVE"`** (plus rule-native non-`100101` MITRE IDs from non-FP Findings).
   - **Result:** A `FALSE POSITIVE` Finding cannot inject stale MITRE tags into the Case, and replaying/updating any Finding cleanly recalculates Case MITRE tags without lingering ghosts from superseded runs.
3. **`case["ti_entries"]` & `case["ti_summary"]`:** Deduplicated union across Findings (bounded to 20 entries, prioritizing `TRUE POSITIVE`/`SUSPICIOUS` Findings first).
4. **`case["features"]`:** Aggregated Case-level Feature Snapshot (recomputed via `compute_case_features(case, src_ip=...)`) while each Finding keeps its own scoped `finding["features"]` and `finding["last_slm_features"]`.
5. **`case["summary"]`:**
   - If there is **1 analyzed Finding**, `case["summary"]` equals that Finding's `summary` verbatim (preserving existing formatting & test compatibility).
   - If there are **multiple analyzed Findings**, render the highest-severity/verdict Finding's full summary as the primary block followed by a concise `Tổng hợp các Finding trong Case (<N> Findings):` digest listing each Finding's `[FND-id] [VERDICT] [MITRE] <title> (<alerts> alerts)`.
6. **`case["analysis_history"]`:** Continues appending per-SLM run records tagged with `finding_id` and `finding_key` (capped at 20).
7. **`case["severity"]` & downstream hooks:** `evaluate_and_escalate_severity` uses rolled-up `verdict`, `seen_mitre_ids`, `max_level`, `alert_count`, and `related_case_ids`; then `correlate_cross_domain_cases` and `contingency_room.sync_case_decisions` run normally.

### 6.7 Manual Replay (Case-Wide & Per-Finding)

- **Reset semantics:**
  - When `reset_verdict_history=True` inside `finalize_case_analysis` / `record_finding_analysis`:
    - If **single-Finding Replay** (`target_finding_id` set): reset ONLY that Finding's `verdict_history`, `mitre_tags` (keeping only its non-`100101` rule-native MITRE IDs), `seen_mitre_ids`, `ti_entries`, `summary`, `feature_reanalysis_count`, and `last_slm_features`; then recompute `Finding Rollup` across all Findings of the Case.
    - If **Case-wide Replay** (`replay_case_alerts(case_id)`): select up to `SOC_CASE_REPLAY_MAX_FINDINGS = 5` prioritized Findings via `select_findings_for_replay(case)` (selecting one representative latest/richest Alert per Finding), reset all selected Findings' stale histories/MITRE tags cleanly on turn 0, run each selected Finding sequentially in `READ_ONLY_TOOLS` mode under `_get_case_exec_lock(case_id)`, and perform **Finding Rollup** after each step.
- **Safety:** `is_manual_replay=True` blocks `execute_phase1_fast_containment`, SOAR firewall blocking, and Phase 2 AR (`tool_wazuh_endpoint_response`), does not inherit `has_blocked_ip=True` from `STATE["stats"]["blocked_ips"]` (Decision 3A), and uses objective replay prompting ignoring `SOC_BLOCKLIST` membership as a `FALSE POSITIVE` signal.

### 6.8 Legacy State Backfill (`ensure_case_findings`)

- Runs automatically inside:
  - `load_persistent_state` (for restored Cases from `soc_state.json`),
  - `ingest_alert_into_findings` (before appending new Alerts),
  - API reads (`GET /api/cases`, `GET /api/cases/{case_id}/findings`),
  - Replay entry (`try_start_case_replay`, `replay_case_alerts`).
- For legacy Cases lacking `case.get("findings")`:
  - Groups existing `case["incident_alerts"]` using `derive_finding_key`, preserves each Alert's `alert_id` and `ai_verdict`/`ai_ti_summary` metadata, assigns `FND-<suffix>-01..NN`, populates `finding["features"]`, and maps legacy `case["verdict"]`/`mitre_tags`/`summary`/`slm_calls` onto the primary/matching Finding (preferring non-100101 or highest-count analyzed Finding when only 1 summary exists) so **no legacy Case data is lost** and Case-level Rollup stays consistent.

### 6.9 HTTP API Endpoints (`agent/web/routes.py`)

Additive, backward-compatible changes only (`cases.js` untouched):
- Existing `GET /api/cases` and `GET /api/state` automatically expose `case["findings"]` and `case["pending_finding_queue"]` (after `ensure_case_findings`).
- **New `GET /api/cases/{case_id}/findings`**: returns `{"success": True, "case_id": case_id, "findings": [...], "pending_finding_queue": [...], "total": N}` (or `{"success": False, ...}` if Case not found).
- **Updated `POST /api/cases/{case_id}/replay`**: accepts optional JSON body `{"finding_id": "..."}` (empty body still triggers Case-wide Replay seamlessly!).
- **New `POST /api/cases/{case_id}/findings/{finding_id}/replay`**: triggers single-Finding read-only Replay via `try_start_case_replay(case_id, finding_id=finding_id)` sharing the exact same busy-lock guard (`is_analyzing` / `_ACTIVE_CASE_REPLAYS`).

---

## 7. Explicit Design Calls Made & Left to Builder

### Calls Made (Defaults & Approved Builder Check Resolutions)
1. **Default env caps:** `SOC_MAX_FINDINGS_PER_CASE=50`, `SOC_MAX_ALERTS_PER_FINDING=50`, `SOC_PENDING_FINDING_QUEUE_MAX=5`, `SOC_CASE_REPLAY_MAX_FINDINGS=5`, `SOC_CASE_ALERT_PROJECTION_CAP=200`.
2. **Sysmon + FIM linking scope (Cách 2):** `norm_path` strips quotes, converts `\` → `/`, lowercases (`c:/users/victim2/downloads/nc.exe`). Two files with the exact same normalized path merge into `EP_FILE:<path>`; process-only alerts fall back to `EP_PROC:<basename>:<rule_id>` (keeping e.g. PowerShell `92057` separate from file drop `92203`/`554`).
3. **`STATE["stats"]` telemetry accuracy:** Incremental Alert counter still counts each raw Alert; per-SLM decision counters (`true_positives`, `false_positives`, `suspicious`, `unknown`) and `STATE["decisions"]` continue tracking per-AI analysis run tagged with `finding_id`, while `Case.verdict` rolls up deterministically from all analyzed Findings.
4. **`get_agent_memory_context` scope (`web/state.py`):** Includes a compact `[Sibling Findings Summary]` line when a Case has multiple Findings alongside the active Finding's `Feature Snapshot`, while explicitly instructing AI to classify **only** the active Finding without inheriting sibling Verdicts.
5. **1A — Scoped cross-Finding execution correlation:** `_case_has_execution_evidence` inspects only the target Finding plus active (`OPEN`) sibling `EP_PROC` execution Findings **if and only if** the target `EP_FILE` Finding is malicious (`is_malicious_ti` / `TRUE POSITIVE`); never cross-taints `EP_FILE` Findings.
6. **2A — Monotonic `ISOLATED (LOCKED)` host guard:** Later static Findings still quarantine files in Phase 1, but cannot overwrite `ISOLATED (LOCKED)` to `TEMP_ISOLATED` or trigger `release_isolation` via LLM or Phase 2 fallback (`wazuh_tools.py`, `safety_gate.py`, `controller.py`).
7. **3A — Live-turn-only `has_blocked_ip`:** Drop `src_ip in STATE["stats"]["blocked_ips"]` pre-seeding in `controller.py`; set `has_blocked_ip = True` only when `tool_block_firewall_ip` executes in the current live turn, preserving Deterministic SOAR for attack traffic without tainting secondary Findings or Manual Replay.
8. **4A — Open FP Case lifecycle & legacy test contracts:** Stop splitting `OPEN` `FALSE POSITIVE` Cases (auto-split/`reopened_from_case_id` applies only when prior FP Case is `CLOSED`), keep 0-byte empty FIM files skipping SLM while recording their isolated Finding, mirror `pending_slm_reason` / sync direct `slm_calls` overrides, and update `tests/test_case_features_and_mitre.py` flat-Case summary assertion to match the multi-Finding digest.

### Left to the Builder (`writing-plans`)
- Exact internal helper names and test fixtures inside `tests/test_finding_engine.py` (testing `finding_engine.py` directly without mocking `STATE` + end-to-end integration tests for mixed TP/FP Endpoint Case, flood isolation `100101` + Suricata `100200` exploit, Priority Queue draining, Case & single-Finding Replay, and legacy `CASE-0085` backfill).
- Refactoring `case_manager.py` callers cleanly (`finalize_case_analysis` delegating Finding update + Rollup to `record_finding_analysis` while retaining optional `finding_id` defaulting via alert metadata match for existing callers/tests).
- Exact HTTP status/error message wording on new `/findings` routes consistent with existing routes in `routes.py`.
