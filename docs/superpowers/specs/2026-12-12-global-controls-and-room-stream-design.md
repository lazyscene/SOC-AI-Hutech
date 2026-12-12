# Design Specification: Global Controls & Approvals (Approach A+), Smart Case/Target Grouping, 3-Tab Rooms, and Full-Bleed Alerts & Controls

**Date:** 2026-12-12  
**Status:** Approved by user  
**Target Area:** Web Console UI (`agent/web/`), Contingency Room / Decisions API (`agent/core/contingency_room.py`, `agent/web/routes.py`), Tests (`tests/test_alerts_and_cases_ui_api.py`)

---

## 1. Problem Statement

Previously, Tactical Decisions / Active Controls & Human Confirmation Gate Approvals could **only** be inspected inside `Contingency Rooms -> Tab Decisions`. This caused two structural pain points:

1. **Blocked / Awkward Access for Unattached Incidents:** When AI or SOC operators generated a blocking/isolation control or a `pending_revert_proposal` on a Case not yet escalated into a Room (or an orphan control `room_id == ""`), operators had no top-level workspace or global badge to inspect and approve it without dragging Cases into Rooms first.
2. **Role Confusion vs. Contingency Rooms:** Duplicating full decision management inside `Case Detail` would dilute the purpose of `Contingency Rooms`, while keeping the master-detail Decisions workbench duplicated inside Rooms created redundant navigation.
3. **Unwieldy Flat List & Boxed Alerts Viewport:** Listing raw `DEC-xxxx` items flatly across multiple Cases becomes noisy rapidly, and wrapping `view-alerts` in a rounded floating card inset from the viewport edges wastes valuable split-pane workspace on desktop.

---

## 2. Finalized Four-Pillar Information Architecture (Approach A+)

| View | Role | Primary Responsibilities | Deliberate Boundaries |
|---|---|---|---|
| **Alerts** (`view-alerts`) | Raw Telemetry Triage | Filter, search (`/`), `j`/`k` navigate, inspect raw logs, tag/triage individual SIEM/NIDS alerts | No firewall/endpoint control lifecycle management |
| **Cases** (`view-cases`) | Single-Incident Investigation | AI summaries, findings, alerts, assets, IOCs, correlation, timeline, analyst notes | **Read-only** `Active Controls & Approvals` summary card jumping straight to `Controls`; no inline decision workbench |
| **Controls** (`view-controls`, *new*) | Global Execution & Human Approval Ledger | Unified view of all Active Controls, `pending_revert_proposal` Human Gate approvals, manual Control execution (`Room` optional), orphan controls, multi-case blast radius, audit trail | No War Room chat or multi-case staging |
| **Contingency Rooms** (`view-rooms`) | Multi-Case War Room Operations | Aggregate related Cases (`Cases` tab), campaign-level overview (`Board` tab), collaborative commander + Qwen AI chat (`Stream` tab) with room-scoped **Live Decisions** right rail | **Removed redundant `Decisions` subtab (`room-subtab-decisions`)** |

---

## 3. Core Design Rules

### 3.1 Sidebar & Global Notification Priority
- Placed inside the **`Investigation`** navigation group directly between `Alerts` and `Contingency Rooms`: `btn-toggle-controls` (`data-view="controls"`, label **`Controls`**).
- Dynamic sidebar badge `#btn-controls-count`:
  - When `pending_revert_proposal > 0` (`status === 'ACTIVE'`): amber priority badge **`{N} chờ`**.
  - Otherwise: calm emerald badge showing **`{active_count}`**.

### 3.2 Controls Workspace Grouping, Deduplication & Ordering
Master Queue (`view-controls`) supports 3 quick-switch grouping modes (`controlsGroupMode`):
1. **`Theo Case` (`case`, default):**
   - Groups controls strictly by origin **`source_case_id || case_id || '__STANDALONE__'`**.
   - **Canonical Deduplication:** A multi-case control (`control_cases = [CASE-0010, CASE-0014, ...]`) renders **once** under its origin Case with a `+{N} cases` blast-radius pill; searching or filtering by any referencing Case still matches the control.
   - **Collapsible Accordion + Urgent-First Sort:**
     1. Groups with `pending_revert_proposal > 0` (pinned at top, amber left accent bar, expanded by default).
     2. Groups with `ACTIVE` controls (newest first, expanded by default).
     3. Separate `Độc lập / Orphan Controls` group when unattached controls exist.
     4. Reverted-only groups pushed to the bottom and **collapsed by default** unless containing the active selection or an active search filter.
   - Group headers display Case verdict badge, Case title, Room badge, urgent/active/reverted counters, and a quick `↗` button to open the Case.
2. **`Theo Host / Target` (`target`):**
   - Groups by impacted entity (`AGENT:{id}`, `IP:{ip}`, `ASSET:{id}`, `CASE:{id}`) enriched from `Asset Manager` when available, using the same urgent-first sorting and reverted-only auto-collapse.
3. **`Phẳng` (`flat`):**
   - Chronological priority list (`Chờ duyệt AI` -> `Active` -> `Reverted`).

`j` / `k` keyboard navigation steps across currently visible items in the rendered queue order; `/` focuses `#controls-search`.

### 3.3 Full-Bleed Workspace Edge Alignment (`Alerts` & `Controls`)
- Views flagged `fullBleed: true` in `VIEW_META` (`alerts`, `controls`) switch `#app-main` cleanly into zero-padding desktop split layout (`p-0 flex flex-col lg:overflow-hidden`) and use `.iris-fullbleed-surface` (no rounded outer card border), maximizing horizontal and vertical split-pane space edge-to-edge against the sidebar and topbar while preserving vertical scrolling on mobile (`< lg`).

### 3.4 Contingency Rooms (3 Tabs + Upgraded Stream Live Decisions)
- Tabs reduced to **`Board`**, **`Stream`**, **`Cases`** (`room-subtab-decisions` and `room-sec-decisions` removed).
- Saved browser state `soc_room_subtab === 'decisions'` automatically migrates to `'stream'` with `streamDecisionPanelOpen = true`.
- `Room -> Board` displays an amber alert banner when the Room has pending proposals (jumping to `Live Decisions` or `Controls` scoped to that Room) and makes `Open decisions` clickable (`openControlsForRoom(room.id)`).
- `Room -> Stream` keeps `aside#stream-decision-pane` (`Live Decisions`), adds a **`Toàn bộ ↗`** header link to `Controls` scoped to that Room, updates `"Mở full ↗"` to jump to `openControlDecision(decId)`, and inserts lightweight 1-line Case dividers when a Room's decisions span ≥ 2 Case groups.

### 3.5 Cases & Asset Manager Integration
- Fix `cases.js` decision matching to inspect `d.case_id`, `d.source_case_id`, and `d.control_cases` (previously checked non-existent `d.linked_case_ids`).
- Add a **read-only** `Active Controls & Approvals` card in `Case Detail -> Summary` plus redirect `Timeline` & `Asset Manager` decision links to `openControlDecision(decId)`.

---

## 4. Minimal Backend Changes (`routes.py` & `contingency_room.py`)
- Add `GET /api/decisions` (returns `decisions` and `audit_logs`).
- Add `POST /api/decisions` calling `create_and_execute_decision(room_id, payload)` where `room_id` is optional (`""` allowed):
  - Explicit invalid `room_id` continues to return an error.
  - Empty `room_id` auto-associates with `_find_room_for_case(case_id)` if `case_id` belongs to an open Room, otherwise executes cleanly with `room_id = ""` without synthesizing a Room.
  - `FLAG_ASSET` continues to require a valid Room.
- Keep `POST /api/rooms/{room_id}/decisions` unchanged for full backward compatibility.
- Update AI/system prompt strings pointing to `Tab Decisions` to reference `Controls & Approvals (hoặc Live Decisions trong Stream)`.
