# Wazuh AR Fail-Closed & Zero-Gap Windows Isolation Ordering — Short Design

**Date:** 2026-12-12  
**Status:** Approved (Approach 2)  
**Scope:** Bugfix synchronized across Windows Active Response C# (`unisolate-endpoint.cs`, `isolate-endpoint.cs`) and SOC SOAR Python (`wazuh_tools.py`, `controller.py`, `contingency_room.py`).

---

## 1. Intent & Why

Real end-to-end testing on Windows 10 (`Agent 003`, `192.168.45.17`) exposed two chained root causes when handling consecutive endpoint drops (`wannacry.bin` -> `nc.exe`) and Phase 1 -> Phase 2 -> Human Gate transitions:

1. **Brief `:1514` firewall gap causing 60–70s `Agent key already in use` + `HTTP 500 Timeout`:**
   - `unisolate-endpoint.cs` (and `RestoreFirewallFromState` in `isolate-endpoint.cs`) deleted the 5 `WazuhIso_*` allow rules (including `WazuhIso_Allow_Wazuh_Out` TCP `:1514,1515`) **before** restoring `firewallpolicy` back to `allowoutbound`.
   - Likewise, `isolate-endpoint.cs` deleted existing `WazuhIso_*` rules before re-adding them during `lock-isolation`, briefly blocking `:1514` when `blockoutbound` was already active.
2. **Fail-open Wazuh AR reporting & over-claiming Phase 1 log:**
   - `dispatch_wazuh_ar()` returned `True` even when `get_wazuh_jwt_token()` failed, when Wazuh returned `1707` (Agent disconnected), or when `requests.put` raised `ReadTimeout`/`ConnectionError`.
   - `execute_phase1_fast_containment()`, `release_isolation`, `keep_isolated`, and `contingency_room.py` updated `STATE["endpoint_containment"]` / decision statuses and logged `[ACTION] Đã cách ly ... dừng tiến trình 'nc.exe'` even when all AR API calls timed out, and did not distinguish preventive `.exe` kill-checks from killing an active PID.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- Eliminate every millisecond where Windows Firewall blocks TCP `:1514/:1515` during `temp-isolate`, `lock-isolation`, and `unisolate`.
- Retry transient `:55000` errors (`Timeout`, `ConnectionError`, HTTP `5xx`) once (`SOC_WAZUH_AR_RETRIES=1`, `SOC_WAZUH_AR_RETRY_DELAY_SEC=1.5`) and fail closed (`return False`) when AR dispatch actually fails or `1707` disconnected.
- Only update `endpoint_containment`, action badges, `ACTIONS`, and Contingency Room revert/execution statuses when corresponding AR dispatches actually succeed; log explicit `[WARNING]` when steps fail.
- Keep preventive `!kill-process` on `.exe` FIM events while wording the log accurately (`"gửi lệnh kiểm tra/dừng phòng ngừa"` vs `"dừng tiến trình"`).

### Non-Goals
- No Web GUI redesign, no `soc_state.json` schema changes, no background deferred AR retry worker (Approach 3).
- No changes to `safety_gate.py` (`GRD_MONOTONIC_ISOLATION_LOCK`) or the Human Confirmation Gate approval concept before un-isolating `ISOLATED (LOCKED)` endpoints.

### Anti-Goals
- Never break existing unit tests (`174/174`) or leave Windows 10 isolated after verification.

---

## 3. Approaches Considered

| Approach | Scope | Selection |
| :--- | :--- | :--- |
| **Approach 1** | Only swap order in `unisolate-endpoint.cs` + `dispatch_wazuh_ar` fail-closed + Phase 1 log wording | Not selected (misses `isolate-endpoint.cs` `lock-isolation` gap and Phase 2 / Contingency Room fail-open checks) |
| **Approach 2** | Approach 1 + `isolate-endpoint.cs` in-place rule update + fail-closed `release_isolation` / `keep_isolated` / `contingency_room.py` | **Selected** |
| **Approach 3** | Approach 2 + background AR retry queue persisted in `soc_state.json` | Deferred |

---

## 4. Architecture & Exact Changes

1. **`client-settings/victim-windows-10/active-response/unisolate-endpoint.cs` & `isolate-endpoint.cs` (`RestoreFirewallFromState`):** restore `firewallpolicy` + profile states for `domainprofile`, `privateprofile`, `publicprofile` FIRST, then delete the 5 `WazuhIso_*` rules AFTER outbound traffic is allowed.
2. **`client-settings/victim-windows-10/active-response/isolate-endpoint.cs` (`EnsureAllowRule` + `Main`):** check if each `WazuhIso_*` rule already exists via `advfirewall firewall show rule name=...`; if present, update in place via `advfirewall firewall set rule name=... new remoteip=... enable=yes` instead of deleting and re-adding.
3. **`agent/tools/wazuh_tools.py`:** fail-closed `dispatch_wazuh_ar` with transient retry (`SOC_WAZUH_AR_RETRIES`, `SOC_WAZUH_AR_RETRY_DELAY_SEC`); `execute_phase1_fast_containment` records only successful containment steps, distinguishes `"active_process"` vs `"preventive_exec"` in logs, emits `[WARNING]` on failed steps, and returns `executed=False` if nothing succeeded (and not locked); `release_isolation` and `keep_isolated` return error and avoid mutating `STATE["endpoint_containment"]` when `dispatch_wazuh_ar` fails.
4. **`agent/core/controller.py` & `agent/core/contingency_room.py`:** skip `release_isolation` in Phase 2 when Phase 1 isolation failed; mark `_execute_tactical_decision` / `_revert_tactical_decision` failed (`False`) on `"Lỗi ..."` / `"Từ chối ..."` so Human Gate reverts never falsely mark `REVERTED`.
