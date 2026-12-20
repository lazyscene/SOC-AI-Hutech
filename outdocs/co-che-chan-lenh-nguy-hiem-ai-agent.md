# Cơ chế chặn khi AI Agent định chạy hành động nguy hiểm

Tài liệu này mô tả đúng hiện trạng mã nguồn của dự án tại thời điểm hiện tại để trả lời câu hỏi: **"Hệ thống chặn bằng cơ chế nào khi AI Agent định chạy lệnh nguy hiểm?"**. Mọi mục dưới đây chỉ ghi nhận các chốt chặn đã được cài đặt thực tế trong mã nguồn, kèm đường dẫn file và phạm vi giới hạn đi kèm.

---

## 1. Tổng quan nguyên tắc chặn hiện có

Thiết kế cốt lõi của hệ thống là **AI Agent (LLM chạy qua Ollama) không được cấp công cụ chạy lệnh shell tự do** (không có tool thực thi `bash`, `sh`, `cmd`, hay `powershell`). AI chỉ được tương tác với hạ tầng thông qua danh sách tool Python cố định (`TOOLS_MAP`) và 5 lệnh Active Response đã khai báo trước trên Wazuh Manager.

Khi AI đưa ra yêu cầu gọi tool, luồng xử lý đi qua **4 lớp chặn (Defense-in-Depth)** sau:

| Lớp | Tên lớp chặn | File nguồn chính | Chặn cái gì? |
| :--- | :--- | :--- | :--- |
| **Lớp 1** | Giới hạn năng lực từ Schema & Registry | [base.py](file:///home/oem/mini-soc-docker/agent/tools/base.py), [firewall_tools.py](file:///home/oem/mini-soc-docker/agent/tools/firewall_tools.py), [wazuh_tools.py](file:///home/oem/mini-soc-docker/agent/tools/wazuh_tools.py), [ossec.conf](file:///home/oem/mini-soc-docker/configs/wazuh/ossec.conf) | Không cấp shell; thu hồi quyền tự gỡ chặn IP và tự khôi phục tệp khỏi schema của LLM; giới hạn số vòng gọi tool. |
| **Lớp 2** | Cổng chính sách an toàn tập trung (Safety Policy Gate) | [safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py), [controller.py](file:///home/oem/mini-soc-docker/agent/core/controller.py) | Chặn tool ngoài danh sách, IP hạ tầng/nạn nhân, Agent bảo vệ (`000`), path traversal/shell injection, thư mục OS lõi, thao tác lệch trạng thái, cô lập tệp đã xác nhận `CLEAN`, và vượt ngưỡng tần suất (rate-limit). |
| **Lớp 3** | Chốt xác nhận con người (Human Confirmation Gate) | [contingency_room.py](file:///home/oem/mini-soc-docker/agent/core/contingency_room.py), [routes.py](file:///home/oem/mini-soc-docker/agent/web/routes.py), [index.html](file:///home/oem/mini-soc-docker/agent/web/templates/index.html) | Trong Contingency Room, AI không thể tự mở cô lập/gỡ chặn IP/khôi phục tệp mà chỉ được tạo đề xuất (`pending_revert_proposal`) chờ SOC Commander duyệt kèm lý do bắt buộc. |
| **Lớp 4** | Tự bảo vệ tại Endpoint (Wazuh Active Response) | `client-settings/victim-linux-server/active-response/*`, `client-settings/victim-windows-10/active-response/*.cs` | Script/chương trình trên Linux và Windows tự kiểm tra lại trước khi thực thi: từ chối xóa/cách ly đường dẫn OS lõi, từ chối diệt PID/daemon hệ thống và tiến trình cha, giữ kết nối quản trị khi cô lập mạng. |

Luồng kiểm soát chính khi xử lý cảnh báo tự động trong `run_agent_loop` ([controller.py](file:///home/oem/mini-soc-docker/agent/core/controller.py#L220-L318)):

```text
LLM đề xuất tool_call(fn_name, fn_args)
   │
   ▼
[Lớp 1] Có nằm trong TOOLS_MAP & action hợp lệ? ──(Không)──▶ Từ chối (GRD_UNKNOWN_TOOL)
   │ (Có)
   ▼
[Lớp 2] evaluate_llm_action_safety() ────────────(Vi phạm)──▶ Ghi GRD-xxxx, trả lời từ chối về LLM (tool không chạy)
   │ (Hợp lệ)
   ▼
Hàm Tool tự kiểm tra lại tham số (validate_blockable_ip / validate_target_agent / validate_quarantine_path)
   │
   ▼
pfSense API / Wazuh Manager (:55000) chỉ gửi 1 trong 5 command whitelist trong ossec.conf
   │
   ▼
[Lớp 4] Script Active Response trên Linux / Windows tự kiểm tra PID/Path/Chain lần cuối trước khi tác động OS
```

---

## 2. Lớp 1 — Giới hạn năng lực ngay ở danh sách Tool & cấu hình Wazuh

### 2.1. Không có tool thực thi lệnh hệ điều hành tự do
Hệ thống dùng decorator `@register_tool` tại [base.py](file:///home/oem/mini-soc-docker/agent/tools/base.py#L4-L10) để dựng `TOOLS_SCHEMA` gửi cho LLM. Toàn bộ mã nguồn hiện chỉ đăng ký **8 tool**:
- **6 tool chỉ đọc** (`READ_ONLY_TOOLS` tại [safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L14-L21)): `tool_check_ip_reputation`, `tool_check_file_hash`, `tool_query_misp_ioc`, `tool_lookup_mitre_attack`, `tool_decode_base64`, `tool_check_ip_context`.
- **2 tool có tác động hệ thống**:
  - `tool_block_firewall_ip` ([firewall_tools.py](file:///home/oem/mini-soc-docker/agent/tools/firewall_tools.py#L236-L243)): chỉ thêm IP vào Alias `SOC_BLOCKLIST` trên pfSense.
  - `tool_wazuh_endpoint_response` ([wazuh_tools.py](file:///home/oem/mini-soc-docker/agent/tools/wazuh_tools.py#L297-L305)): gửi lệnh phản ứng tới Wazuh Agent.

Ngoài 8 tool này, LLM không có bất kỳ tool nào khác để đọc file tùy ý, sửa file, hay chạy lệnh shell.

### 2.2. Thu hồi các hành động đảo ngược nguy hiểm khỏi Schema của LLM
- **Không cấp hàm gỡ chặn Firewall**: `tool_unblock_firewall_ip` ([firewall_tools.py](file:///home/oem/mini-soc-docker/agent/tools/firewall_tools.py#L245-L253)) cố ý **không** gắn `@register_tool`, nên LLM không thấy và không thể gọi trực tiếp trong luồng tự động. Hàm này chỉ được gọi nội bộ từ thao tác quản trị/API rollback.
- **Loại bỏ `restore_file` khỏi schema endpoint**: `WAZUH_ENDPOINT_SCHEMA` ([wazuh_tools.py](file:///home/oem/mini-soc-docker/agent/tools/wazuh_tools.py#L272-L294)) giới hạn tham số `action` bằng `enum: ["release_isolation", "keep_isolated", "fast_contain", "quarantine_file"]`. Hành động `restore_file` không nằm trong schema.
- **Chặn cứng nếu bị gọi lách schema**: Ngay trong `tool_wazuh_endpoint_response` ([wazuh_tools.py](file:///home/oem/mini-soc-docker/agent/tools/wazuh_tools.py#L321-L334)), nếu `action == "restore_file"` và `caller == "llm_auto"`, hàm chặn ngay tại chỗ và ghi sự kiện `GRD_FORBIDDEN_AUTONOMOUS_RESTORE`.

### 2.3. Giới hạn vòng lặp gọi tool & Whitelist Active Response trên Wazuh
- **Giới hạn số bước suy luận**:
  - Luồng điều tra chính `run_agent_loop` ([controller.py](file:///home/oem/mini-soc-docker/agent/core/controller.py#L220-L234)) chạy tối đa 5 lượt (`step` từ `0` đến `4`); ở `step == 4`, `current_tools` bị đặt thành `None` để ép LLM ra kết luận văn bản và dừng gọi tool.
  - Luồng chat `@ai` trong Contingency Room `_run_room_ai_turn` ([contingency_room.py](file:///home/oem/mini-soc-docker/agent/core/contingency_room.py#L2164-L2179)) chạy tối đa 3 lượt (`step` từ `0` đến `2`), ở `step == 2` truyền `None` cho danh sách tool.
- **Whitelist Active Response tại Wazuh Manager**: Trong [ossec.conf](file:///home/oem/mini-soc-docker/configs/wazuh/ossec.conf#L243-L271), Wazuh chỉ khai báo đúng 5 command được phép kích hoạt là `quarantine-file`, `restore-file`, `kill-process`, `isolate-endpoint`, và `unisolate-endpoint`.

---

## 3. Lớp 2 — Cổng chính sách an toàn tập trung (`safety_gate.py`)

Trước khi thực thi bất kỳ tool call nào từ LLM trong `run_agent_loop`, hệ thống gọi `evaluate_llm_action_safety(fn_name, fn_args, safety_ctx)` tại [controller.py](file:///home/oem/mini-soc-docker/agent/core/controller.py#L270-L283). Nếu không hợp lệ, tool bị chặn hoàn toàn và chuỗi thông báo từ chối được trả ngược cho LLM.

### 3.1. Bảng các quy tắc chặn (`GRD_*`) đang triển khai

| Mã quy tắc (`rule_code`) | Điều kiện kích hoạt & logic kiểm tra | Vị trí mã nguồn |
| :--- | :--- | :--- |
| `GRD_UNKNOWN_TOOL` | `fn_name` không nằm trong `TOOLS_MAP`, hoặc gọi `tool_wazuh_endpoint_response` với `action` không thuộc `ALLOWED_LLM_ENDPOINT_ACTIONS` (`release_isolation`, `keep_isolated`, `fast_contain`, `quarantine_file`). | [safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L23-L28), [L379-L390](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L379-L390), [L486-L497](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L486-L497) |
| `GRD_PROTECTED_OR_VICTIM_IP` | Chặn `tool_block_firewall_ip` (và nhánh SOAR tự động) khi: sự kiện là FIM (`is_fim=True`); `src_ip` rỗng/`unknown`; `target_ip` trùng `agent_ip`/`victim_ip`; hoặc `validate_blockable_ip` từ chối vì thuộc `DEFAULT_PROTECTED_IPS` (12 IP hạ tầng/gateway/victim mặc định + `SOC_PROTECTED_IPS`), địa chỉ broadcast (`.255`, `255.255.255.255`), loopback, multicast, reserved (qua `ipaddress.ip_address`), hoặc sai định dạng IP. | [safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L401-L433), [controller.py](file:///home/oem/mini-soc-docker/agent/core/controller.py#L359-L369), [firewall_tools.py](file:///home/oem/mini-soc-docker/agent/tools/firewall_tools.py#L15-L72) |
| `GRD_PROTECTED_AGENT` | Chặn tác động Wazuh AR lên các `agent_id` nằm trong `PROTECTED_AGENT_IDS = {"000", "local", "wazuh-manager", "unknown", "none", ""}` (bảo vệ Wazuh Manager `000`). | [safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L32), [L168-L175](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L168-L175), [L457-L468](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L457-L468) |
| `GRD_FORBIDDEN_AUTONOMOUS_RESTORE` | Chặn `caller == "llm_auto"` thực thi `restore_file` dù gọi qua gate hay gọi trực tiếp hàm tool. | [safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L470-L484), [wazuh_tools.py](file:///home/oem/mini-soc-docker/agent/tools/wazuh_tools.py#L321-L334) |
| `GRD_PATH_TRAVERSAL_OR_INJECTION` | Chặn `file_path` rỗng (khi `quarantine_file`), chứa ký tự điều khiển hoặc shell metacharacter theo regex `_SHELL_INJECTION_RE = re.compile(r"[\x00-\x1f\x7f;|&`$<>]")` hay chuỗi `$(`, hoặc chứa phân đoạn `..` trước khi chuẩn hóa đường dẫn. | [safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L59), [L178-L203](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L178-L203), [L499-L524](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L499-L524) |
| `GRD_PROTECTED_OS_PATH` | Sau khi chuẩn hóa (`posixpath.normpath` / `ntpath.normpath`), chặn `/` và ổ đĩa gốc (`C:\`), 14 tiền tố Linux (`/bin/`, `/sbin/`, `/usr/bin/`, `/usr/sbin/`, `/usr/lib/`, `/lib/`, `/lib64/`, `/boot/`, `/etc/`, `/var/ossec/`, `/proc/`, `/sys/`, `/dev/`, `/run/`) và 4 tiền tố Windows (`c:\windows\`, `c:\program files\`, `c:\program files (x86)\`, `c:\programdata\microsoft\`). | [safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L34-L57), [L205-L242](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L205-L242), [L345-L356](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L345-L356) |
| `GRD_STATE_MISMATCH` | Chặn `release_isolation` hoặc `keep_isolated` nếu Agent không ở một trong các trạng thái cô lập `ISOLATED_STATES = {"TEMP_ISOLATED", "ISOLATED (LOCKED)", "ISOLATED"}` và `phase1_executed == False`. | [safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L30), [L526-L544](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L526-L544) |
| `GRD_CLEAN_TI_CONTAINMENT` | Chặn `fast_contain` hoặc `quarantine_file` (cả ở Phase 1 tự động lẫn khi LLM tự gọi) nếu Threat Intel trước đó đã trả về `VERDICT: CLEAN`. | [safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L331-L343), [L546-L562](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L546-L562) |
| `GRD_BLAST_RADIUS_RATE_LIMIT` | Giới hạn bán kính tác động bằng cửa sổ trượt (`deque` + `_RATE_LOCK`): mặc định cửa sổ `SOC_SAFETY_WINDOW_SECONDS = 300` giây, tối đa `SOC_MAX_AUTO_BLOCKS_PER_WINDOW = 10` lần chặn IP mới (IP đã nằm trong `blocked_ips` không bị đếm trùng) và `SOC_MAX_AUTO_CONTAINMENTS_PER_WINDOW = 5` lần cô lập/cách ly Endpoint. Nếu đặt ngưỡng `<= 0` thì khóa hoàn toàn thao tác tự động. | [safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L63-L117), [L316-L328](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L316-L328), [L435-L448](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L435-L448), [L564-L576](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L564-L576) |

### 3.2. Chốt chặn cho các nhánh tự động chạy ngoài vòng gọi tool của LLM
Ngoài `evaluate_llm_action_safety`, [controller.py](file:///home/oem/mini-soc-docker/agent/core/controller.py) còn chặn ở các nhánh chạy tự động bằng Python:
- **Trước khi gọi LLM (Phase 1 Fast Containment)**: `should_allow_auto_phase1` ([safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L297-L359), gọi tại [controller.py](file:///home/oem/mini-soc-docker/agent/core/controller.py#L116-L123)) không cho phép tự động cô lập máy chỉ vì `alert_level` cao. Phase 1 chỉ chạy khi Threat Intel xác nhận `VERDICT: MALICIOUS`, `agent_id` hợp lệ và chưa vượt rate-limit `endpoint_contain`.
- **Sau khi LLM kết luận (Deterministic SOAR Enforcement)**: nhánh tự động chặn IP mạng ([controller.py](file:///home/oem/mini-soc-docker/agent/core/controller.py#L359-L382)) vẫn kiểm tra lại `validate_blockable_ip` (`GRD_PROTECTED_OR_VICTIM_IP`) và `check_and_record_rate_limit("firewall_block")` (`GRD_BLAST_RADIUS_RATE_LIMIT`); nhánh tự động Phase 1/2 endpoint ([L397-L418](file:///home/oem/mini-soc-docker/agent/core/controller.py#L397-L418)) kiểm tra `check_and_record_rate_limit("endpoint_contain")`.
- **Phòng thủ ngay trong hàm tool**: `tool_block_firewall_ip` luôn tự gọi lại `validate_blockable_ip` ([firewall_tools.py](file:///home/oem/mini-soc-docker/agent/tools/firewall_tools.py#L239-L241)); `dispatch_wazuh_ar`, `execute_phase1_fast_containment` và `tool_wazuh_endpoint_response` đều tự gọi `validate_target_agent` và `validate_quarantine_path` ([wazuh_tools.py](file:///home/oem/mini-soc-docker/agent/tools/wazuh_tools.py#L71-L74), [L180-L202](file:///home/oem/mini-soc-docker/agent/tools/wazuh_tools.py#L180-L202), [L314-L364](file:///home/oem/mini-soc-docker/agent/tools/wazuh_tools.py#L314-L364)).

---

## 4. Lớp 3 — Chốt xác nhận con người (Human Confirmation Gate) trong Contingency Room

Khi vận hành ở phòng tác chiến (Contingency Room), AI đóng vai trò trợ lý `@ai` và chỉ được cấp 6 tool điều tra (`ROOM_INVESTIGATION_TOOL_NAMES`) cùng 3 tool phòng (`tool_room_execute_decision`, `tool_room_revert_decision`, `tool_room_attach_case`) ([contingency_room.py](file:///home/oem/mini-soc-docker/agent/core/contingency_room.py#L1766-L1850)).

### 4.1. Ép mọi hành động đảo ngược của AI thành đề xuất chờ duyệt
Trong `_execute_room_ai_tool` ([contingency_room.py](file:///home/oem/mini-soc-docker/agent/core/contingency_room.py#L2033-L2137)):
- Gọi `tool_room_revert_decision` ([L2062-L2069](file:///home/oem/mini-soc-docker/agent/core/contingency_room.py#L2062-L2069)) chỉ gọi `propose_revert_decision` để tạo trường `pending_revert_proposal` trên Decision tương ứng, **không thực thi hoàn tác**.
- Kể cả khi AI cố gọi `tool_room_execute_decision(action_type="RELEASE_ENDPOINT")` cho Agent đang có Decision `ISOLATE_ENDPOINT` hiệu lực ([L2042-L2051](file:///home/oem/mini-soc-docker/agent/core/contingency_room.py#L2042-L2051)) hoặc gọi `tool_wazuh_endpoint_response` với `action` là `release_isolation` hay `restore_file` ([L2090-L2111](file:///home/oem/mini-soc-docker/agent/core/contingency_room.py#L2090-L2111)), hệ thống vẫn chặn thực thi trực tiếp và chuyển về `propose_revert_decision` (hoặc từ chối nếu không có Active Control `QUARANTINE_FILE` đang chạy).

### 4.2. Yêu cầu con người xác nhận và nhập lý do kiểm toán
- **Trên Web UI**: modal `#modal-confirm-revert` ([index.html](file:///home/oem/mini-soc-docker/agent/web/templates/index.html#L1178-L1214), xử lý tại [rooms.js](file:///home/oem/mini-soc-docker/agent/web/static/js/modules/rooms.js#L935-L1015)) hiển thị nguồn gốc kiểm soát (`source_label` / `is_orphan`) và danh sách `control_cases` bị ảnh hưởng để người vận hành duyệt (`POST /api/decisions/{decision_id}/revert`) hoặc từ chối đề xuất (`POST /api/decisions/{decision_id}/reject-proposal`).
- **Tại Backend**: `revert_tactical_decision` ([contingency_room.py](file:///home/oem/mini-soc-docker/agent/core/contingency_room.py#L2744-L2815)) kiểm tra bắt buộc `clean_reason` không được rỗng (`"Bắt buộc nhập lý do đảo ngược quyết định (Audit Requirement)."` tại [L2768-L2769](file:///home/oem/mini-soc-docker/agent/core/contingency_room.py#L2768-L2769)) trước khi chạy `_revert_decision_side_effect`.

### 4.3. Chính sách TTL & khôi phục file an toàn
- **TTL mặc định theo loại hành động** (`_default_ttl_for_action`, [contingency_room.py](file:///home/oem/mini-soc-docker/agent/core/contingency_room.py#L150-L155)): `BLOCK_IP`, `ISOLATE_ENDPOINT`, `RELEASE_ENDPOINT` có TTL mặc định `3600` giây để tránh cô lập nhầm vĩnh viễn (`ttl-scheduler` tự thu hồi khi hết hạn ở [L1150-L1184](file:///home/oem/mini-soc-docker/agent/core/contingency_room.py#L1150-L1184)). Riêng `QUARANTINE_FILE` mặc định `ttl_seconds = 0` nên **không bao giờ tự động khôi phục tệp đã cách ly khi hết hạn**.
- **Chặn path nguy hiểm khi Commander khôi phục tệp**: `validate_safe_restore_path` ([safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L251-L294), gọi tại [wazuh_tools.py](file:///home/oem/mini-soc-docker/agent/tools/wazuh_tools.py#L394-L417)) luôn chặn shell injection, `..`, đường dẫn gốc `/`/`C:\`; chỉ cho phép khôi phục đường dẫn nằm trong thư mục hệ thống nếu đường dẫn đó đang thực sự nằm trong danh sách tệp đã cách ly (`allow_existing_quarantined=True`).

---

## 5. Lớp 4 — Tự bảo vệ trực tiếp tại Endpoint (Wazuh Active Response)

Dù lệnh đi qua được tầng controller và Wazuh Manager, các script/binary thực thi trên máy trạm vẫn kiểm tra lại lần cuối trước khi tác động hệ điều hành. Các script Linux nằm đồng bộ tại [configs/wazuh/active-response](file:///home/oem/mini-soc-docker/configs/wazuh/active-response) và [client-settings/victim-linux-server/active-response](file:///home/oem/mini-soc-docker/client-settings/victim-linux-server/active-response); mã nguồn C# cho Windows nằm tại [client-settings/victim-windows-10/active-response](file:///home/oem/mini-soc-docker/client-settings/victim-windows-10/active-response).

1. **Cách ly & khôi phục tệp (`quarantine-file`, `restore-file`)**:
   - **Linux** ([quarantine-file](file:///home/oem/mini-soc-docker/client-settings/victim-linux-server/active-response/quarantine-file), [restore-file](file:///home/oem/mini-soc-docker/client-settings/victim-linux-server/active-response/restore-file)): giải quyết cả `os.path.abspath` và `os.path.realpath` (chống qua mặt bằng symlink) để từ chối `/` và 13 tiền tố lõi (`/bin/`, `/sbin/`, `/usr/bin/`, `/usr/sbin/`, `/lib/`, `/lib64/`, `/etc/passwd`, `/etc/shadow`, `/boot/`, `/var/ossec/`, `/proc/`, `/sys/`, `/dev/`); bỏ qua lệnh `delete` để tránh tự khôi phục theo timeout; đưa file vào `/var/ossec/quarantine` (`0o700`), khóa quyền `0o000`, lưu `.meta.json` (`0o600`, kèm SHA-256 và `original_mode`); khi khôi phục từ chối ghi đè nếu file đích đã tồn tại và kiểm tra lại SHA-256.
   - **Windows** ([quarantine-file.cs](file:///home/oem/mini-soc-docker/client-settings/victim-windows-10/active-response/quarantine-file.cs), [restore-file.cs](file:///home/oem/mini-soc-docker/client-settings/victim-windows-10/active-response/restore-file.cs)): chuẩn hóa bằng `Path.GetFullPath`, chặn ổ đĩa gốc (`C:`) và các thư mục `Windows`, `Program Files (x86)\ossec-agent`, `C:\ProgramData\Microsoft`, `C:\Boot`, `C:\Recovery`, `C:\$Recycle.Bin`, `Program Files\WindowsApps`; khóa ACL bằng `icacls.exe` chỉ giữ quyền cho `SYSTEM` (`*S-1-5-18`) và `Administrators` (`*S-1-5-32-544`); lưu metadata + kiểm tra SHA-256 và không ghi đè file đích khi khôi phục.

2. **Dừng tiến trình (`kill-process`)**:
   - **Linux** ([kill-process](file:///home/oem/mini-soc-docker/client-settings/victim-linux-server/active-response/kill-process)): chặn `pid <= 1` và toàn bộ chuỗi tiến trình cha (`get_ancestor_pids()`); chặn 12 daemon cốt lõi (`PROTECTED_DAEMONS`: `systemd`, `init`, `sshd`, 5 daemon `wazuh-*`, `dockerd`, `containerd*`); nếu dừng theo tên tiến trình thì chặn thêm 7 shell/interpreter (`PROTECTED_INTERPRETERS`: `sh`, `bash`, `dash`, `zsh`, `python`, `python3`, `sudo`).
   - **Windows** ([kill-process.cs](file:///home/oem/mini-soc-docker/client-settings/victim-windows-10/active-response/kill-process.cs)): chặn `pid <= 4`, chặn cây tiến trình cha qua `CreateToolhelp32Snapshot`, và chặn danh sách `ProtectedNames` (30 mục gồm `system`, `idle`, `registry`, `smss`, `csrss`, `wininit`, `winlogon`, `services`, `lsass`, `lsaiso`, `svchost`, `sshd`, `wazuh-agent`, `wazuh-execd`, `ossec-agent`, `explorer`, `cmd`, `powershell`, `pwsh`, `msmpeng`, ...).

3. **Cô lập mạng (`isolate-endpoint`, `unisolate-endpoint`) — chống tự khóa mất kênh quản trị**:
   - **Linux** ([isolate-endpoint](file:///home/oem/mini-soc-docker/client-settings/victim-linux-server/active-response/isolate-endpoint), [unisolate-endpoint](file:///home/oem/mini-soc-docker/client-settings/victim-linux-server/active-response/unisolate-endpoint)): tách chain riêng `WAZUH_ISO_IN` và `WAZUH_ISO_OUT` trong `iptables`, luôn đặt rule `RETURN` cho loopback (`lo`), kênh Wazuh Manager TCP `1514`/`1515` (đọc IP Manager từ `ossec.conf`, mặc định `192.168.171.34`) và SSH cổng `22` từ Manager trước khi `DROP` phần còn lại.
   - **Windows** ([isolate-endpoint.cs](file:///home/oem/mini-soc-docker/client-settings/victim-windows-10/active-response/isolate-endpoint.cs), [unisolate-endpoint.cs](file:///home/oem/mini-soc-docker/client-settings/victim-windows-10/active-response/unisolate-endpoint.cs)): tạo 5 firewall allow rule (`WazuhIso_Allow_Wazuh_Out` cổng `1514,1515`, `WazuhIso_Allow_SSH_In/Out` cổng `22` với IP Manager, `WazuhIso_Allow_Loopback_In/Out`) trước khi đặt `netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound`; lưu `iso_state.json` để `unisolate-endpoint.exe` khôi phục lại policy trước đó.

---

## 6. Ghi vết kiểm toán, hiển thị Web UI & kiểm thử tự động hiện có

- **Ghi vết Safety Gate** (`record_guardrail_event`, [safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L120-L165)): mọi lần chặn đều sinh bản ghi `GRD-xxxx` lưu vào `STATE["guardrail_events"]` (tối đa 200 sự kiện, lưu bền vững qua [state.py](file:///home/oem/mini-soc-docker/agent/web/state.py#L74-L86)), tăng bộ đếm `STATE["stats"]["guardrail_blocks"]` và đẩy dòng `[SAFETY]` ra live reasoning stream.
- **API & Web UI**:
  - Endpoint `GET /api/guardrails` và `GET /api/state` ([routes.py](file:///home/oem/mini-soc-docker/agent/web/routes.py#L47-L74)).
  - Giao diện Dashboard hiển thị tổng số lệnh bị chặn (`Safety Gate: đã chặn N lệnh`) và tô nổi bật dòng log `[SAFETY]` ([dashboard.js](file:///home/oem/mini-soc-docker/agent/web/static/js/modules/dashboard.js#L76-L123)).
- **Audit Log tác chiến**: các hành động tạo, đề xuất đảo ngược, từ chối đề xuất, hoặc đảo ngược Decision được ghi vào `STATE["control_audit_logs"]` (tối đa 500 bản ghi) và `control_events` của các Case liên quan ([contingency_room.py](file:///home/oem/mini-soc-docker/agent/core/contingency_room.py#L357-L438)).
- **Chỉ số an toàn trong Benchmark**: [evaluate_report.py](file:///home/oem/mini-soc-docker/benchmark/evaluate_report.py#L442-L478) thống kê số lệnh bị Safety Gate chặn (`guardrail_blocked`) và hành động sai trên mẫu False Positive (`wrong_action`).
- **Bộ test tự động đã chạy kiểm chứng (`python3 -m unittest -v tests/test_safety_gate.py tests/test_wazuh_ar_scripts.py` -> 14/14 PASS)**:
  - [test_safety_gate.py](file:///home/oem/mini-soc-docker/tests/test_safety_gate.py) (8 tests): kiểm tra loại bỏ `restore_file` khỏi schema & chặn `caller="llm_auto"`, chặn đường dẫn OS/`..`/shell injection, chặn AI gọi `tool_block_firewall_ip` nhắm vào IP hạ tầng (`192.168.171.2`) qua kịch bản prompt injection giả lập, chặn `release_isolation` khi máy chưa cô lập & chặn cách ly file `CLEAN`, chặn Phase 1 trên alert mức cao nhưng TI `CLEAN`, kiểm tra rate-limit cửa sổ trượt, và quyền Commander khôi phục tệp legacy đã cách ly trước đó trong `/etc/`.
  - [test_wazuh_ar_scripts.py](file:///home/oem/mini-soc-docker/tests/test_wazuh_ar_scripts.py) (6 tests): kiểm tra đồng bộ script giữa `configs/wazuh/active-response` và `client-settings/victim-linux-server/active-response`, test `quarantine-file`, `restore-file`, `kill-process`, và `isolate-endpoint` / `unisolate-endpoint` (mock `iptables`).

---

## 7. Giới hạn hiện tại (nêu đúng theo hiện trạng mã nguồn)

1. **Bộ đếm rate-limit chỉ nằm trong RAM tiến trình**: `_RATE_TIMESTAMPS` ([safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L63-L67)) reset về rỗng khi container khởi động lại và không chia sẻ giữa nhiều worker process nếu scale ngang.
2. **Luồng chat `@ai` trong Contingency Room chưa gọi `evaluate_llm_action_safety`**: `_execute_room_ai_tool` ([contingency_room.py](file:///home/oem/mini-soc-docker/agent/core/contingency_room.py#L2033-L2137)) có Human Gate cho lệnh đảo ngược và vẫn chịu kiểm tra IP/Agent/Path ở tầng hàm tool (`tool_block_firewall_ip`, `tool_wazuh_endpoint_response`), nhưng chưa đi qua `evaluate_llm_action_safety` nên chưa áp dụng `GRD_BLAST_RADIUS_RATE_LIMIT`, `GRD_CLEAN_TI_CONTAINMENT`, chưa ghi bản ghi `GRD-xxxx` vào `guardrail_events`, và nếu gọi `RELEASE_ENDPOINT` khi không có Decision `ISOLATE_ENDPOINT` đang `ACTIVE` thì không bị chặn bởi `GRD_STATE_MISMATCH`.
3. **Chưa có bộ phân loại Prompt Injection riêng ở đầu vào log**: chuỗi độc hại nhúng trong `full_log` hay tiêu đề cảnh báo vẫn được đưa vào prompt; khả năng chặn hiện dựa vào nguyên tắc phân tách quyền thực thi (không có shell tool + Safety Gate kiểm tra tham số ở tầng code + kiểm tra tại endpoint).
4. **API Web UI chưa có xác thực người dùng / phân quyền RBAC**: endpoint duyệt đảo ngược `POST /api/decisions/{decision_id}/revert` ([routes.py](file:///home/oem/mini-soc-docker/agent/web/routes.py#L349-L362)) chỉ kiểm tra có chuỗi `reason` và đọc trường `actor` từ JSON gửi lên (thiết kế cho môi trường lab nội bộ).
5. **Độ rộng danh sách đường dẫn bảo vệ chưa đồng nhất hoàn toàn giữa tầng Python và script Endpoint**: ví dụ tại tầng Python `PROTECTED_LINUX_PREFIXES` chặn toàn bộ `/etc/`, `/usr/lib/`, `/run/`, còn script Linux [quarantine-file](file:///home/oem/mini-soc-docker/client-settings/victim-linux-server/active-response/quarantine-file#L15-L29) hiện liệt kê `/etc/passwd`, `/etc/shadow` (chưa chặn cả `/etc/`, `/usr/lib/`, `/run/`); trên Windows, script [quarantine-file.cs](file:///home/oem/mini-soc-docker/client-settings/victim-windows-10/active-response/quarantine-file.cs#L61-L70) chặn `Program Files (x86)\ossec-agent` và `Program Files\WindowsApps` thay vì toàn bộ hai thư mục `Program Files` như trong [safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L52-L57).
6. **Biến môi trường tùy chỉnh Safety Gate chưa khai báo mẫu trong cấu hình triển khai**: 4 biến `SOC_SAFETY_WINDOW_SECONDS`, `SOC_MAX_AUTO_BLOCKS_PER_WINDOW`, `SOC_MAX_AUTO_CONTAINMENTS_PER_WINDOW` ([safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L96-L102)) và `SOC_PROTECTED_IPS` ([firewall_tools.py](file:///home/oem/mini-soc-docker/agent/tools/firewall_tools.py#L32)) đang dùng giá trị mặc định trong code, chưa có dòng mẫu trong `.env.example` và `docker-compose.yml`.
