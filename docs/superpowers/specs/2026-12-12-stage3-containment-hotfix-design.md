# Stage 3 Demo & Endpoint Containment 3-Layer Hotfix — Short Design

**Date:** 2026-12-12  
**Status:** Approved (Approach 2)  
**Scope:** Small synchronized hotfix across SOC backend Python, Windows Active Response C#, and Stage 3 PowerShell verification script.

---

## 1. Intent & Why

Three high-impact demo failure modes were identified during end-to-end tracing of Stage 3 (`Invoke-LabStage3.ps1` → Wazuh FIM `554` / Sysmon `92057` & `92203` → `finding_engine.py` → `execute_phase1_fast_containment` → `quarantine-file.exe` / `kill-process.exe`):

1. **Missed or mis-targeted process termination:** When FIM (`Rule 554`, `nc.exe`) merges with Sysmon EID 11 (`Rule 92203`, parent `powershell.exe` + PID), `execute_phase1_fast_containment` evaluated `proc_target = process_id or process_name`, sending `!kill-process` for the transient/protected `powershell.exe` PID while never inferring/killing `nc.exe` from `file_path`.
2. **File stays in `Downloads` OR file moves while shell stays alive:** `MoveFileWithLockRecovery` in `quarantine-file.cs` only invoked `TerminateLockingProcessesForPath` inside `catch (IOException)`:
   - Intra-volume NTFS `File.Move` can succeed without throwing `IOException`, moving `nc.exe` while the reverse shell keeps running in memory.
   - Locked executables/ACLs under .NET Framework 4.x can throw `UnauthorizedAccessException`, bypassing lock recovery and returning `false` cleanly while the SOC server/UI assumes containment ran.
3. **False-green verification & missing 3-layer checks in `Invoke-LabStage3.ps1`:** `elapsed -ge 15` triggered a green pass even if `nc.exe` died immediately or payload failed inside hidden `powershell.exe`; `Copy-Item` → `Start-Process` lacked a 2s FIM hash window; pre-flight checks, honest quarantine/Phase-2 lock verification, and `-Mode Cleanup` were missing.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- Always infer and target non-protected executable filenames from `file_path` in Phase 1 even when Sysmon provides a protected parent process/PID (`powershell.exe`), with a configurable inter-step delay (`SOC_PHASE1_KILL_TO_QUARANTINE_DELAY_SEC`, default `0.5s`).
- Preserve combined evidence (hashes, file paths, process/payload, MITRE tags) across multi-rule Finding alerts in both live queue (existing `_merge_pending_alert_snapshot`) and Replay (`_select_representative_alert`).
- Proactively terminate processes executing from `resolvedTarget`, clear `ReadOnly`, handle both `IOException` and `UnauthorizedAccessException`, and verify `File.Exists(dest) && !File.Exists(resolvedTarget)` in `quarantine-file.cs`.
- Make `Invoke-LabStage3.ps1` fail fast on payload errors, check real disk/log evidence for `!kill-process`, `!quarantine-file`, and Phase 2 `lock-isolation`, and support `-Mode Prepare`, `-Mode Run`, and `-Mode Cleanup`.

### Non-Goals
- No closed-loop two-way AR ACK redesign in Web GUI / `soc_state.json` schema (Approach 3).
- No changes to network blocking (`pfSense`), `safety_gate.py` allowlists, or Linux AR scripts.

### Anti-Goals
- Never break existing unit tests (`171/171`).
- Never relax `ProtectedProcessNames` or protected OS path checks.
- Never fake success on timeout/missing binary or introduce non-ASCII/PS7 syntax into `Invoke-LabStage3.ps1`.

---

## 3. Constraints

- `finding_engine.py` must remain pure (no `web.state`, `threading`, `fastapi`, `tools.wazuh_tools`, `tools.firewall_tools` imports).
- `Invoke-LabStage3.ps1` must remain 100% pure ASCII, LF line endings, and Windows PowerShell 5.1 compatible.
- `quarantine-file.cs` must compile cleanly under `.NET Framework 4.x` (`csc.exe`) with existing `System.Web.Extensions.dll` reference.
- Live deployment to Win10 (`victim2@192.168.45.17`) must avoid `powershell -EncodedCommand` over SSH so it does not trigger `Rule 92057`.

---

## 4. Approaches Considered

| Approach | Scope | Trade-offs | Selection |
| :--- | :--- | :--- | :--- |
| **Approach 1** | Python (`wazuh_tools.py`, `finding_engine.py`) + `Invoke-LabStage3.ps1` | Fastest, skips Win10 C# rebuild, but leaves NTFS same-volume move & `UnauthorizedAccessException` unguarded in `quarantine-file.exe`. | Not selected |
| **Approach 2** | Approach 1 + `quarantine-file.cs` rebuild & deploy to Win10 | Small, targeted hotfix (zero UI/schema risk) that closes all 3 failure modes end-to-end. | **Selected** |
| **Approach 3** | Approach 2 + closed-loop endpoint ack state machine in Web UI | Production-ideal, but modifies state schema, `tailers.py`, `routes.py`, and frontend right before demo. | Deferred |

---

## 5. Architecture & Exact Changes

1. **`agent/tools/wazuh_tools.py`**: Sync `_PROTECTED_PROCESS_BASENAMES`, evaluate unprotected alert process targets first (`process_id` / `process_name`) while skipping protected parents (e.g., Sysmon `powershell.exe`), fall back to inferring executable basenames from valid `file_path` whenever unprotected target is absent or different, and wait `SOC_PHASE1_KILL_TO_QUARANTINE_DELAY_SEC` (`0.5s` default, clamped `[0.0, 5.0]`) between `!kill-process` and `!quarantine-file`.
2. **`agent/core/finding_engine.py`**: Keep `_merge_pending_alert_snapshot` for pending queue items and apply it in `_select_representative_alert` across Finding alerts while retaining primary alert identity (`alert_id`, `rule_id`, `title`, `full_log`).
3. **`client-settings/victim-windows-10/active-response/quarantine-file.cs`**: Call `TerminateLockingProcessesForPath(resolvedTarget)` and clear `ReadOnly` before attempting `File.Move`, handle both `IOException` and `UnauthorizedAccessException` across 5 retries (`250ms`), and verify `File.Exists(dest) && !File.Exists(resolvedTarget)`.
4. **`outdocs/demo-kit/Invoke-LabStage3.ps1`**: Add Administrator check, `GetFullPath` sanitization + FIM-free `$StagingDir` enforcement, synced `_EXECUTABLE_EXTENSIONS`/`ProtectedProcessNames`, upgraded `-Mode Prepare` pre-flight check, honest `-Mode Run` status handshake + 2s FIM hash gap + 3-layer artifact verification, and `-Mode Cleanup`.

---

## 6. Verification & Deployment

1. Add unit tests in `tests/test_fim_and_ti_pipeline.py`, `tests/test_finding_engine.py`, and `tests/test_wazuh_ar_scripts.py`, then run full `python3 -m unittest discover -s /home/oem/mini-soc-docker/tests -p "test_*.py" -v`.
2. Restart `soc-ai-agent` and confirm HTTP 200 on `http://127.0.0.1:8080/api/state`.
3. Copy `Invoke-LabStage3.ps1` and `quarantine-file.cs` via `scp` to `victim2@192.168.45.17`, compile `quarantine-file.exe` with `csc.exe`, run an isolated read-only smoke test against `quarantine-file.exe`, and validate `Invoke-LabStage3.ps1` with PowerShell 5.1 `Parser::ParseFile`.
