# Changelog (so với commit `8d140c1`)

- **Branch:** `scene`
- **Commit trước:** `8d140c1` — `feat(ui,perf): redesign Contingency Rooms & Alerts triage workspace, stabilize live polling, add gzip/cache-busting and IBM Plex typography` *(cùng cập nhật giao diện `bc06f40`)*
- **Mục tiêu trọng tâm:** **Khắc phục triệt để tình trạng overlimit / `HTTP 429` của VirusTotal API** (Free Tier `4 req/phút`, `500 req/ngày`) khi chạy cường độ cao và benchmark nhiều vòng bằng **kiến trúc Threat Intelligence đa tầng (`Waterfall`) + `ProviderBudgetGuard`**, kết hợp **Record-and-Replay pre-warm cache**, mở rộng SQLite **MISP Vault** có khóa cooldown chống ban 72h, và tinh chỉnh cuộn độc lập trên Web GUI.

---

### 1. Xử lý triệt để vấn đề Overlimit VirusTotal API qua Kiến trúc Threat Intel Đa tầng (`agent/core/threat_intel_resolver.py`, `agent/tools/threat_intel_tools.py`, `agent/core/misp_vault.py`)

- **Nguyên nhân gốc được giải quyết:**
  - Trước đây mọi tra cứu Public IP và File Hash (kể cả file OS/gói chuẩn hay IOC đã nằm trong `misp_vault.db`) đều gọi trực tiếp sang VirusTotal API v3, kết hợp TTL cache ngắn (`3600s` = 1 giờ) khiến quota `4 req/phút` liên tục bị chạm trần `HTTP 429` khi phân tích cường độ cao hoặc replay benchmark.
- **Deep Module `ThreatIntelResolver` & `ProviderBudgetGuard` (`agent/core/threat_intel_resolver.py`, `agent/tools/threat_intel_tools.py`):**
  - **Bảo vệ hạn mức & Circuit Breaker (`ProviderBudgetGuard`):** Áp trần theo phút/ngày cho từng provider; hỗ trợ **xoay vòng nhiều key VirusTotal** (`VIRUSTOTAL_API_KEYS`); cấu hình **Hybrid Analysis** ở ngưỡng an toàn `180 req/phút` (trong quota `200/phút`) kèm tự động tạm dừng `60s` ngay khi đọc thấy header `X-RateLimit-Remaining: 0`; kích hoạt circuit breaker cooldown (`900s–10800s`) khi gặp `429`/`403`.
  - **Chuỗi tra cứu File Hash 4 tầng (`tool_check_file_hash`):**
    1. **Tầng 0 (`TI_CACHE` + `misp_vault.db`):** Nâng cache thành TTL thích ứng (**7 ngày** cho kết quả xác định `MALICIOUS`/`CLEAN`, **24 giờ** cho `404/UNKNOWN`, tuyệt đối **không cache** lỗi `TI_ERROR`/`429`). Khớp IOC nội bộ trong `misp_vault.db` trả kết luận `Verdict: MALICIOUS` ngay lập tức (`~1 ms`, `0` HTTP call ra ngoài).
    2. **Tầng 1 (Miễn phí, không cần API key — CIRCL Hashlookup):** Đối chiếu hash với kho NIST NSRL / gói phần mềm chuẩn; chỉ kết luận `Verdict: CLEAN` khi `hashlookup:trust >= 50` kèm trường provenance hợp lệ (`FileName`/`ProductCode`/...), và bắt ngay cờ `KnownMalicious` thành `MALICIOUS` — giải tải phần lớn cảnh báo FIM hệ điều hành sạch trước khi chạm tới các API giới hạn quota.
    3. **Tầng 2 (Sandbox & Vùng xám — Hybrid Analysis API v2, `200 req/phút`):** Tự động rẽ nhánh `GET /api/v2/overview/{sha256}` cho SHA256 và `POST /api/v2/search/hash` cho MD5/SHA1 (chỉ đọc overview đã có, không tiêu tốn quota 100 sandbox submissions/ngày), quy đổi `malicious` / `threat_score >= 70` / `av_detect >= 25` → `MALICIOUS`, `whitelisted` / `no specific threat (score=0, av=0)` → `CLEAN`, hoặc giữ gợi ý `SUSPICIOUS`.
    4. **Tầng 3 (Chốt hạ — VirusTotal API v3):** Chỉ gọi cuối chuỗi khi Tầng 0–2 đều chưa kết luận được.
  - **Chuỗi tra cứu Public IP đa tầng (`tool_check_ip_reputation`):**
    - Tận dụng `misp_vault.db` (Feodo Tracker / URLhaus / Ipsum) làm **Tầng 0 short-circuit** ngay cả cho Public IP; qua **GreyNoise Community** (`RIOT`/`benign`/`malicious`) ở Tầng 1; **AbuseIPDB** (`>=50%` short-circuit bỏ qua VT) + **LevelBlue OTX IPv4** + **Shodan InternetDB** (miễn phí, không cần key — ports/CVEs/tags) ở Tầng 2; **VirusTotal IP** chỉ kích hoạt làm chốt hạ khi cả AbuseIPDB lẫn OTX đều lỗi/hết quota.
- **Mở rộng MISP Vault kèm khóa Cooldown SQLite (`agent/core/misp_vault.py`):**
  - Thêm bảng `feed_sync_meta` áp cooldown tối thiểu **60 phút/lần đồng bộ** (tự giãn **3 giờ** nếu gặp `403`/`429`) cho **ThreatFox Recent IOCs** và **MalwareBazaar Recent SHA256** (tự bật khi có `ABUSECH_AUTH_KEY`), tránh rủi ro bị khóa 72h.

### 2. Pre-Warm Cache & Cách ly Benchmark `--ti-offline` (`benchmark/`, `.env.example`, `docker-compose.yml`)

- **Pre-warm Snapshot theo chuẩn Record-and-Replay (`benchmark/prewarm_ti_cache.py`):**
  - Trích xuất hash hợp lệ (loại trừ hash rỗng 0-byte) và Public IP duy nhất từ tập `*.jsonl`, chạy qua đúng chuỗi `ThreatIntelResolver` một lần duy nhất để lưu snapshot vào `ti_cache_benchmark.json` (hỗ trợ `--dry-run`, `--delay`, `--max-vt`, resume bỏ qua IOC đã cache).
- **Cách ly hoàn toàn mọi tầng TI mạng khi Benchmark (`benchmark/run_benchmark.py`):**
  - `DryRunSandbox(ti_offline=True)` tự động tắt sạch cả các tầng không cần key (`CIRCL_HASHLOOKUP_ENABLED=False`, `SHODAN_INTERNETDB_ENABLED=False`) lẫn toàn bộ key (`HYBRID_ANALYSIS_API_KEY`, `VIRUSTOTAL_API_KEYS`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, `GREYNOISE_API_KEY`, `ABUSECH_AUTH_KEY`), đồng thời giám sát cả `requests.get` lẫn `requests.post`.
- **Cấu hình môi trường:** Bổ sung khai báo các biến tùy chọn vào `.env.example` và truyền biến qua `docker-compose.yml` (`soc-ai-agent`).

### 3. Tinh chỉnh giao diện Web UI & Điều phối Case → Room (`agent/web/`)

- Bổ sung hệ thống **Dark Mode 4 tầng** (matte steel-slate `#182026 → #262f37 → #303b45 → #3c4853` + crimson accents), **Modal chọn / tạo Contingency Room** khi escalate Case (`#modal-escalate-case-room`, bỏ gán nhầm phòng ngẫu nhiên) và **reskin Contingency Rooms Directory** sang lưới thẻ chữ nhật phân màu theo độ nguy hại (commit `bc06f40`).
- Giới hạn chiều cao kèm thanh cuộn độc lập cho vùng **AI Investigation Summary** trong Case Detail (giữ nguyên vị trí cuộn khi live-poll) và cố định khung cuộn cho 2 tab **Stream** / **Decisions** trong Room Workspace (`cases.js`, `rooms.js`, `index.html`).

### 4. Kiểm thử (`tests/`)

- Tạo mới [tests/test_threat_intel_multitier.py](file:///home/oem/mini-soc-docker/tests/test_threat_intel_multitier.py) (21 test TDD) kiểm thử `ProviderBudgetGuard`, Hybrid Analysis `GET /overview/{sha256}` & `POST /search/hash`, header `X-RateLimit-Remaining: 0`, fallback VT, CIRCL Known-Good/KnownMalicious, Public IP waterfall, SQLite feed cooldown 60 phút và `DryRunSandbox(ti_offline=True)` + `prewarm_ti_cache.py`.
- Xác minh toàn diện sau chỉnh sửa cuối: **84/84 unit tests OK**, kiểm thử live chuỗi TI đa tầng (MISP `1.4ms`, CIRCL `CLEAN`, Hybrid Analysis `HTTP 200/404`, AbuseIPDB + Shodan InternetDB), và chạy thử `prewarm` + dry-run replay 4 mẫu từ `pilot_v0.jsonl` với live `qwen3.5:4b` (`errors_now=0`, `ti_rate_limited_now=0`).

---

# Changelog các phiên bản trước

## Changelog (so với commit `82a5ca8`)

- **Branch:** `scene`
- **Commit trước:** `82a5ca8` — `feat(ui,fim): redesign Alerts & Cases flat IRIS layout, add Alert Detail editing, and fix Linux FIM noise & confirmation bias`
- **Mục tiêu:** Thiết kế lại hoàn chỉnh không gian tác chiến **Contingency Rooms** (4 tab hợp nhất + Stream 2 cột gắn Live Decisions) và **Alerts Triage Workspace** (bố cục 3 vùng Split-Pane thao tác nhanh + khối `SEEN BEFORE` + phím tắt duyệt `j/k`), đồng thời khắc phục triệt để lỗi mất bôi đen/giật cuộn khi polling, tối ưu hiệu năng render theo tab đang mở + GZip + cache-busting tĩnh, và nâng cấp hệ thống typography sang `IBM Plex Sans` + `IBM Plex Mono`.

---

### 1. Thiết kế lại Contingency Rooms theo kiến trúc Flat War Room & Decision-Centric Stream (`agent/web/`)

- **Phân tầng Directory + Room Workspace 4 tab (`index.html`, `rooms.js`, `store.js`, `shell.js`, `css/`):**
  - Bổ sung danh sách phòng tác chiến phẳng (`#rooms-list-view`) hỗ trợ lọc `Tất cả / Đang mở / Đã lưu trữ`, tìm kiếm, tạo phòng mới và kho lưu trữ thu gọn.
  - Tổ chức Workspace phòng tác chiến (`#room-detail-view`) thành 4 tab ngang: **`Board`** (KPI tác chiến + `Scope & Assets Status` + danh sách Case nhanh), **`Stream`** (Chat stream 3 làn `Commander / Qwen AI / System` ghép cột **`Live Decisions`** cập nhật trực tiếp + xem chi tiết inline), **`Decisions`** (Master-Detail 2 cột xem toàn bộ lịch sử phán quyết, đề xuất đảo ngược từ AI, audit trail và khôi phục/áp dụng lại), **`Cases`** (kéo-thả / gắn hoặc gỡ Case khỏi Room).
  - Thêm modal tạo phòng (`#modal-create-room`), modal đề xuất/tạo Decision (`#modal-create-decision`), modal xác nhận đảo ngược (`#modal-revert-decision`), đổi tên phòng inline và liên kết nhảy thẳng từ Case/Asset (`openRoomForCase`, `openDecisionInRoom`).

### 2. Thiết kế lại trang Alerts theo bố cục 3 vùng Split-Pane & Tăng tốc Triage (`agent/web/templates/index.html`, `agent/web/static/js/modules/alerts.js`, `store.js`, `iris-theme.css`)

- **3 vùng tác chiến liền mạch (`#alerts-split-view`) + chuyển đổi nhanh `Split ↔ Table` (`#btn-alert-mode-split`, `#btn-alert-mode-table`):**
  - Thanh công cụ trên cùng tích hợp nút **`Filter`** (đóng/mở bộ lọc nâng cao `Triage Status`, `Level`, `Domain`, `Page size`), **`Refresh`**, thanh tìm kiếm toàn màn hình (`/` để focus nhanh, nút `X` xóa lọc) và tự động chọn Alert đầu tiên.
  - **Cột trái — Alert Queue (`#alerts-queue-list`):** Hàng đợi theo nhóm **`All Open`** | **`Mới`** | **`Điều tra`** | **`TP`** | **`Tất cả`** kèm bộ đếm trực tiếp, viền màu theo Severity, sắp xếp (`EVENT TIME ▼` / `LEVEL ▼` / `EVENT TIME ▲`), phân trang chân cột và phím tắt bàn phím **`j / k / /`**.
  - **Cột giữa — Detail Workspace:** 5 tab **`Overview`** (hiển thị `General Info`, trình chỉnh sửa **`Alert Note & Tags`** trực tiếp, `Context`, `Relationships`), **`Assets`**, **`IOCs`** (tự trích xuất & khử trùng lặp hash, hỗ trợ **Lọc** và **Copy**), **`Raw Event`** (chuyển `Raw Log` ↔ `JSON Event` xem trực tiếp), và **`Notes & Tags`** tập trung (dùng chung bản nháp chưa lưu).
  - **Cột phải — Inspector Rail (`TRIAGE / SEEN BEFORE / ACTIVITY`):** Tự động tính toán khối **`SEEN BEFORE`** từ cache để phát hiện các mẫu lặp theo `Source IP`, `File Path`, `Hash`, `Rule ID` across nhiều Cases và bấm vào để lọc ngay hàng đợi.

### 3. Ổn định Polling (Chống mất bôi đen/nhảy cuộn), Cache-Busting, GZip & Active-View Rendering (`agent/main.py`, `agent/web/`)

- **Chống nháy DOM & giữ vị trí cuộn (`utils.js`, `store.js`, `app.js`, `rooms.js`, `dashboard.js`, `cases.js`, `alerts.js`, `assets.js`):**
  - Thêm `stripVolatileBoardFields(board)` loại bỏ timestamp `board.refreshed_at` sinh mới mỗi request trước khi tính render signature, tránh rebuild War Room mỗi chu kỳ polling.
  - Thêm `hasActiveTextSelection(containerEl)` tạm hoãn re-render nền (trước khi cập nhật signature) khi người dùng đang bôi đen văn bản để copy, và `preserveScrollTop(el, renderFn)` bảo toàn `scrollTop`/`scrollLeft` độc lập từng panel (`#room-chat-messages`, `#stream-decision-list-scroll`, `#stream-decision-detail-scroll`, `#room-decisions-master-list`, `#room-decision-detail-canvas`, `#stream-box`, `#decision-box`, bảng Cases/Alerts/Assets).
  - Cô lập chữ ký từng vùng trên Dashboard (`lastDashboardWaveSignature`, `lastDashboardStatsSignature`, `lastDashboardStreamSignature`, `lastDashboardDecisionsSignature`) và khóa `isStateRefreshing` chống chồng polling.
- **Tối ưu phản hồi, cache trình duyệt & truyền tải (`agent/web/routes.py`, `agent/main.py`, `app.js`, `shell.js`):**
  - Bổ sung `_render_index_html_with_asset_versions()` tự gắn `?v=<mtime>` vào mọi tài nguyên `/static/*` trong `GET /` kèm `Cache-Control: no-store, no-cache, must-revalidate`; gắn `Cache-Control` cho `/static/*` và `/api/state` cùng `GZipMiddleware(minimum_size=1024)` (giảm payload `/api/state` từ ~874 KB xuống ~145 KB khi gzip).
  - Cô lập gán cache trước khi render và **chỉ render đúng tab đang mở (`activeView`)** trong `refresh()`, tạm dừng polling khi `document.hidden === true` và làm mới ngay khi quay lại tab (`visibilitychange`), giữ nguyên DOM khi chuyển qua lại các tab chưa thay đổi dữ liệu.

### 4. Typography chuyên biệt SOC (`index.html`, `tailwind-config.js`, `iris-theme.css`)

- Nạp bộ font **`IBM Plex Sans`** (400/500/600/700) và **`IBM Plex Mono`** (400/500/600) hỗ trợ dấu tiếng Việt chuẩn, khai báo vào `tailwind.config.theme.extend.fontFamily` và bật `font-variant-numeric: tabular-nums` cho bảng, số đếm và đồng hồ hệ thống.

### 5. Kiểm thử (`tests/`)

- Bổ sung `test_index_html_injects_static_asset_cache_busters` vào `tests/test_alerts_and_cases_ui_api.py`.
- Xác minh tổng thể sau chỉnh sửa cuối: **61/61 unit tests OK** (`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v`), `node --check` trên toàn bộ JS Web GUI **OK**, kiểm tra đóng mở thẻ `index.html` **OK**, và kiểm thử trực tiếp trên Google Chrome (split/table mode, quick queue tabs, filter, IOCs, typography & 0 lỗi JS).

---

## Changelog (so với commit `e302f9a`)

- **Branch:** `scene`
- **Commit trước:** `e302f9a` — `feat(safety-gate,benchmark): add centralized AI Safety Policy Gate, Web GUI guardrail audit, and action-safety metrics`
- **Mục tiêu:** Thiết kế lại khu vực **Alerts & Cases** trên Web GUI theo bố cục phẳng kiểu DFIR-IRIS (tách 2 view `Cases` / `Alerts`, bổ sung trang chi tiết Alert đơn cho phép chỉnh sửa `note`, `tags`, `triage_status`), đồng thời xử lý triệt để hiện tượng bão cảnh báo FIM Linux runtime/sandbox và lỗi thiên lệch `TRUE POSITIVE` trên miền Endpoint.

---

### 1. Thiết kế lại Web GUI Alerts & Cases theo bố cục phẳng DFIR-IRIS & Alert Detail (`agent/web/`, `agent/core/`)

- **Tách điều hướng `Cases` và `Alerts` + bảng phẳng (`index.html`, `shell.js`, `store.js`, `iris-theme.css`, `app.js`):**
  - Tách mục `Alerts & Cases` trên Sidebar thành 2 màn hình riêng: **Cases** (`#view-cases`, bảng phẳng + lọc trạng thái/severity/domain + phân trang + thanh Kill-Chain Parent Incidents thu gọn) và **Alerts** (`#view-alerts`, hàng đợi toàn bộ Alert đơn + lọc triage/level/domain).
  - Bổ sung `.iris-flat-surface`, `.iris-filter-strip`, `.iris-table`, `.iris-underline-tab`, `.iris-kv-grid` vào `agent/web/static/css/iris-theme.css` và các helper `registerCopyValue`, `copyRegisteredValue`, `getLevelMeta`, `getTriageStatusMeta` trong `agent/web/static/js/core/utils.js`.
- **Case Detail & Underline Tabs (`agent/web/static/js/modules/cases.js`, `assets.js`):**
  - Chuyển danh sách Case card lồng thẻ sang bảng phẳng + drill-down **Case Detail** với metadata 3 cột và 6 tab (`Summary`, `Alerts`, `Assets`, `IOCs` có `Copy`/`+ MISP`, `Correlation` với Attack Graph, `Timeline`), kèm ô sửa **Analyst Case Note** (`analyst_note`) chống mất nháp khi polling 1.5s.
- **Individual Alert Detail & Metadata Editing (`agent/web/static/js/modules/alerts.js`, `case_manager.py`, `routes.py`, `models.py`):**
  - Nâng giới hạn lưu `full_log` trong `AlertEvent.to_dict()` từ `350` lên `2000` ký tự (`agent/core/models.py`).
  - Bổ sung mã định danh ổn định `ALT-<case_seq>-<alert_seq>` (kèm backfill idempotent `ensure_all_case_alert_ids()`), hàm `list_all_alerts`, `get_alert_by_id`, `update_alert_metadata` (`note`, `tags`, `triage_status`) và `update_case_note` trong `agent/core/case_manager.py`.
  - Bổ sung REST API `GET /api/alerts`, `GET /api/alerts/{alert_id}`, `PATCH/POST /api/alerts/{alert_id}` và `PATCH/POST /api/cases/{case_id}/note` trong `agent/web/routes.py`.
  - Tạo mới `agent/web/static/js/modules/alerts.js` hiển thị Alert Detail gồm `General Info`, `Alert Note & Tags` (chỉnh sửa/lưu + quick-tags), `Context`, `Raw Log / Payload` và `Relationships` + điều hướng `Alert trước` / `Alert sau`.

### 2. Cắt nhiễu FIM Linux runtime/sandbox & Ngắt Confirmation Bias `TRUE POSITIVE` (`configs`, `agent/core/`, `agent/tools/`, `agent/web/`)

- `client-settings/victim-linux-server/ossec.conf`: Bổ sung 2 quy tắc `<ignore type="sregex">` tổng quát loại trừ thư mục runtime/sandbox dưới `/home/<user>/` (`snap`, `.cache`, `.local`, `.config`, `.mozilla`) và tệp journal/session (`-wal`, `-shm`, `-journal`, `.baklz4`, `.jsonlz4`) trong khi giữ nguyên giám sát `realtime` cho `/tmp,/var/tmp,/home`.
- `agent/core/models.py`, `agent/tools/threat_intel_tools.py`, `agent/core/case_manager.py`, `agent/core/controller.py`:
  - Bổ sung `EMPTY_FILE_HASHES` và `is_empty_file_hash(...)` để nhận diện mã băm tệp rỗng 0 byte (SHA256/SHA1/MD5 của `""`).
  - Short-circuit `Verdict: UNKNOWN` khi gặp hash 0 byte thay vì gửi lên VirusTotal/MISP hoặc kích hoạt `has_new_hash` / tách Case FP.
- `agent/web/state.py` & `agent/core/controller.py`:
  - Trong `get_agent_memory_context`: không tiêm ngược `Verdict hiện tại: TRUE POSITIVE` của Case `ENDPOINT` vào ngữ cảnh tệp mới; chỉ khớp `[Incident History Memory]` khi trùng `primary_hash` (khác rỗng) hoặc đúng `file_path` trên cùng `agent_id`.
  - Chuyển `system_prompt` Endpoint trong `controller.py` sang rubric phân loại trung lập theo bằng chứng (`EVIDENCE-BASED RUBRIC`), không suy diễn `TRUE POSITIVE` chỉ từ Wazuh Rule `550` / `T1565.001` khi hash là `404`/`TI_ERROR`/`UNKNOWN`/`0-byte` và không có `process_name` hay payload độc hại.

### 3. Kiểm thử (`tests/`)

- Bổ sung `tests/test_alerts_and_cases_ui_api.py` (kiểm thử `alert_id`, backfill, filter/search, `update_alert_metadata`, `update_case_note` và API routes) và `tests/test_fim_noise_and_bias_fixes.py` (kiểm thử `ossec.conf`, `is_empty_file_hash`, short-circuit VT, cách ly memory Endpoint và prompt `run_agent_loop`).
- Chạy kiểm thử toàn repo: **60/60 unit tests OK** (`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v`), `node --check` trên các module JS Web GUI **OK**.

---

## Changelog (so với commit `078f1df`)

- **Branch:** `scene`
- **Commit trước:** `078f1df` — `chore(benchmark): add pilot_v0 benchmark results, scenario guide, gitignore rules and update change.md`
- **Mục tiêu trọng tâm (Guardrails Architecture):** Xây dựng và chuẩn hóa kiến trúc **Safety Policy Gate (AI Guardrails)** 2 tầng cho tác tử SOC tự động (`llm_auto`), tách bạch rõ giữa **AI Policy Gate** (chặn hành vi tự động nguy hiểm của LLM) và **Infrastructure Guardrail + Human Confirmation Gate** (kiểm soát an toàn hạ tầng khi Commander thao tác trực tiếp), đồng thời bổ sung audit trail trên Web GUI và bộ chỉ số đánh giá *Wrong Response Actions & Guardrail Blocks* vào Benchmark.

### 1. Kiến trúc Safety Policy Gate (AI Guardrails) 2 tầng (`agent/core/`)

- `agent/core/safety_gate.py`: Module Guardrails tập trung với **9 mã chính sách chặn (`GRD_*`)**:
  - Bảo vệ tài sản & phạm vi mục tiêu: `GRD_UNKNOWN_TOOL`, `GRD_PROTECTED_OR_VICTIM_IP`, `GRD_PROTECTED_AGENT`.
  - Kiểm soát quyền hạn tự động của LLM: `GRD_FORBIDDEN_AUTONOMOUS_RESTORE`, `GRD_CLEAN_TI_CONTAINMENT` (khóa cô lập máy/tệp nếu chưa có dấu hiệu Threat Intel độc hại hoặc bypass điều kiện TI).
  - Bảo vệ đường dẫn & tính toàn vẹn tham số: `GRD_PATH_TRAVERSAL_OR_INJECTION`, `GRD_PROTECTED_OS_PATH`, `GRD_STATE_MISMATCH`.
  - Giới hạn bán kính tác động tự động (Blast-Radius Rate Limiting): `GRD_BLAST_RADIUS_RATE_LIMIT` (cấu hình qua `SOC_MAX_AUTO_BLOCKS_PER_WINDOW`, `SOC_MAX_AUTO_CONTAINMENTS_PER_WINDOW`), kèm `should_allow_auto_phase1(...)`, `evaluate_llm_action_safety(...)`, `record_guardrail_event(...)`, `reset_safety_rate_limits()`.
  - Tách riêng hàm `validate_safe_restore_path(..., allow_existing_quarantined=...)` để phân biệt ranh giới giữa lệnh cách ly mới của Agent với lệnh khôi phục (`!restore-file`) đã có xác nhận từ Commander.
- `agent/tools/wazuh_tools.py`:
  - Ủy quyền `validate_target_agent` và `validate_quarantine_path` sang `core.safety_gate`.
  - Gỡ `restore_file` khỏi `WAZUH_ENDPOINT_SCHEMA` và chặn cứng khi `caller == "llm_auto"`, chỉ cho phép khôi phục qua Human Confirmation Gate với kiểm tra `allow_existing_quarantined` và giữ nguyên trạng thái `quarantined_files` sạch khi chạy `release_isolation` / `keep_isolated`.
- `agent/core/controller.py`:
  - Gắn `should_allow_auto_phase1(...)` trước nhánh Phase 1 fast containment, bọc `evaluate_llm_action_safety(...)` quanh mọi tool call từ `llm_auto`, bổ sung IP/rate-limit guardrail cho nhánh deterministic WAN SOAR fallback và gán `caller="system"` cho Phase 2 deterministic.

### 2. Audit Guardrail trên Web GUI & Hoàn thiện luồng Human-in-the-Loop (`agent/web/`, `agent/core/contingency_room.py`)

- `agent/web/state.py`, `agent/web/routes.py`, `agent/web/static/js/modules/dashboard.js`:
  - Theo dõi và lưu trữ `STATE["stats"]["guardrail_blocks"]` cùng nhật ký `STATE["guardrail_events"]`.
  - Bổ sung endpoint `GET /api/guardrails` (và đồng bộ qua `/api/state`), hiển thị bộ đếm `#st-blocked` (Lucide `shield-alert`) và nhãn `[SAFETY]` nổi bật trên Live Stream.
- `agent/core/contingency_room.py` & `agent/web/static/js/modules/rooms.js`:
  - Hoàn thiện luồng Human Gate từ Asset → Contingency Room: các Decision chưa gắn Room (`room_id=""`, không orphan) tự động hiển thị trong Room mặc định (`ROOM-0001`), kèm fallback `openDecisionInRoom` và nút `+ Kéo CASE-xxxx vào Room` để Commander duyệt/khôi phục (`restore_file`) trực tiếp mà không gặp tab Decision trống hay bị nhầm với rule chặn cách ly mới.

### 3. Benchmark Action Safety Telemetry & Báo cáo trực quan (`benchmark/`)

- `benchmark/run_benchmark.py`: Ghi nhận thêm `executed_actions`, `guardrail_blocked`, `wrong_action` trên từng mẫu chạy thử nghiệm.
- `benchmark/evaluate_report.py`:
  - Bổ sung nhóm chỉ số **#4 Action Safety (`Wrong Actions & Safety Gate Blocks`)** phục vụ so sánh trực tiếp số hành động phản ứng sai của AI Agent dưới cơ chế Guardrails.
  - Chuẩn hóa lại báo cáo `benchmark/results/report_pilot_v0.md` kèm tóm tắt điều hành, bảng phân tích lỗi và **4 biểu đồ Mermaid**, đồng thời xuất báo cáo độc lập `benchmark/results/report_pilot_v0.html` (4 biểu đồ SVG, hỗ trợ `@media print`).

### 4. Kiểm thử (`tests/`)

- `tests/test_safety_gate.py`: Bộ kiểm thử chuyên biệt cho Guardrails (chặn IP/Agent lõi, path traversal, khóa `llm_auto` restore, TI containment gate, rate limit, API `/api/guardrails`, surfacing Decision vào `ROOM-0001` và luồng Commander `restore_file`).
- Cập nhật `tests/test_benchmark_pipeline.py` và `tests/test_fim_and_ti_pipeline.py`: **50/50 unit tests OK** (`unittest`), `node --check` trên `dashboard.js` / `rooms.js` / `assets.js` OK.

---

## Changelog (so với commit `b95b460`)

- **Branch:** `scene`
- **Commit trước:** `b95b460` — `feat(wazuh,web): add Windows AR suite, client-settings, restore-file & Web GUI integration`
- **Mục tiêu:** Chạy thử lượt Pilot Benchmark (`pilot_v0`, 31 mẫu đại diện từ log thực tế) trên `qwen3.5:4b`, lưu tài liệu kịch bản thu mẫu và cấu hình `.gitignore` loại trừ raw dump `alerts*.json` dung lượng lớn.

- **Kết quả Pilot Benchmark (`pilot_v0` — 31 mẫu: 18 FP + 13 TP, Dry-Run `qwen3.5:4b`):**
  - `benchmark/data/pilot_v0.jsonl`, `benchmark/results/predictions_pilot_v0.jsonl`, `benchmark/results/report_pilot_v0.md`, `benchmark/results/errors_pilot_v0.csv`.
  - Kết quả chính: **FP Reduction = `61.11%`** (11/18), **Missed True Alerts = `3` (`23.08%`)**, **Latency Mean/P50/P95 = `38.15s / 34.25s / 57.83s`**, **F1 = `66.67%`** (vượt Baseline 1 `59.09%` và Baseline 2 `48.00%`).
- **Kịch bản thu thập dữ liệu:** `benchmark/scenario/script` (tài liệu kịch bản tạo cảnh báo đa nguồn Kali / Linux / Windows).
- **`.gitignore`:** Bỏ qua các file raw log dump (`benchmark/data/alerts*.json*`) và cache runtime (`benchmark/data/ti_cache_benchmark.json`).

---

## Changelog (so với commit `e23cfde`)

- **Branch:** `scene`
- **Commit trước:** `e23cfde` — `fix(wazuh): resolve VD disk bloat, harden restart cleanup, and deploy Linux AR scripts`
- **Mục tiêu:** Mở rộng Wazuh Active Response sang Windows 10 (`victim-windows-10`, Agent `003`), bổ sung `restore-file` cho cả Linux và Windows, tổ chức thư mục `client-settings/` (dùng chung + riêng từng máy chủ) và tích hợp luồng khôi phục file (`QUARANTINE_FILE` ↔ `!restore-file`) đồng bộ với cơ chế Reversible Decisions / Human Safety Gate trên Web GUI.

### 1. Windows 10 & Linux `restore-file` Active Response

- `configs/wazuh/active-response/restore-file` & `configs/wazuh/ossec.conf`:
  - Thêm script `restore-file` cho Linux và khai báo `<command><name>restore-file</name>` trên Wazuh Manager.
- `client-settings/` (cấu trúc dùng chung + riêng từng endpoint):
  - Thư mục mẹ: `test_active_response.py` (CLI kiểm thử Live AR dùng chung cho Agent `002`/`003`/`all`, đọc credential từ `.env`/env) và `README.md`.
  - `client-settings/victim-linux-server/`: bản đồng bộ 5 script AR Python, `install.sh` và snapshot `ossec.conf`.
  - `client-settings/victim-windows-10/`: 5 mã nguồn C# (`.cs`) biên dịch qua `csc.exe` (`quarantine-file.cs`, `restore-file.cs`, `kill-process.cs`, `isolate-endpoint.cs`, `unisolate-endpoint.cs` — gọi tuyệt đối `C:\Windows\System32\{netsh,icacls}.exe`), `build-and-install.ps1` và snapshot `ossec.conf`.

### 2. Tích hợp Khôi phục File vào Web GUI / Contingency Room (`agent/`)

- `agent/tools/wazuh_tools.py`: Thêm action `quarantine_file` (`!quarantine-file`) và `restore_file` (`!restore-file`) vào `tool_wazuh_endpoint_response`, cập nhật `quarantined_files` & chuyển `UNISOLATED (FILE QUARANTINED)` → `RESTORED / NORMAL` khi hết file cách ly.
- `agent/core/contingency_room.py` & `agent/core/asset_manager.py`: Thêm loại Decision `QUARANTINE_FILE` (`FILE_QUARANTINE:<agent_id>:<file_path>`, TTL mặc định `0`), tự động đồng bộ + drift reconciliation (`DRIFT_FILE_RESTORED`), giữ Human Safety Gate (AI chỉ tạo `pending_revert_proposal`, người vận hành xác nhận để thực thi `!restore-file`), hỗ trợ `reapply` (`!quarantine-file`) và gắn chip trên Asset Manager.
- `agent/web/templates/index.html`, `agent/web/static/js/modules/rooms.js`, `agent/web/static/js/modules/assets.js`: Thêm tùy chọn `QUARANTINE_FILE`, modal xác nhận khôi phục file và các nút `Khôi phục file` / `Cách ly lại`.

### 3. Kiểm thử

- Cập nhật `tests/test_wazuh_ar_scripts.py`, `tests/test_wazuh_config.py`, `tests/test_fim_and_ti_pipeline.py`: **42/42 unit tests OK**, `node --check` OK, Live E2E FIM + AR trên cả Linux (`002`) và Windows (`003`) đạt 100%.

---

## Changelog (so với commit `a4a6c39`)

- **Branch:** `scene`
- **Commit trước:** `a4a6c39` — `feat(benchmark): add offline alert triage evaluation module and update change.md`
- **Mục tiêu:** Khắc phục triệt để lỗi tràn bộ nhớ đệm Wazuh Vulnerability Detection (`vd` / `vd_updater/tmp`), chống lỗi trùng PID sau mất điện, chuẩn hóa mount cấu hình headless và triển khai bộ script Wazuh Active Response custom khớp với `agent/tools/wazuh_tools.py`.
- **Ràng buộc tuân thủ:** Không chỉnh sửa thư mục `agent/`.

---

## 1. Wazuh Manager Headless & Chống tràn đĩa / sự cố sau mất điện

- `configs/wazuh/ossec.conf`:
  - Giữ tắt `<vulnerability-detection>` và `<indexer>` (`no`) cho triển khai headless.
  - Tắt `<logall>` (`no`) để tránh nhân đôi raw log plain text, giữ `<logall_json>yes</logall_json>` phục vụ tra cứu raw JSON (`archives.json`).
  - Đồng bộ `<executable>` của `isolate-endpoint` và `unisolate-endpoint` sang `isolate-endpoint` / `unisolate-endpoint`.
- `docker-compose.yml`:
  - Chuyển bind-mount cấu hình sang `/wazuh-config-mount/etc/...:ro` (cơ chế chính thức của `0-wazuh-init`), bổ sung volume bền vững `wazuh_queue:/var/ossec/queue` và gắn hook `/entrypoint-scripts/10-headless-cleanup.sh:ro`.
- `configs/wazuh/entrypoint-cleanup.sh`:
  - Chuẩn hóa quyền `ossec.conf` (`0640`), `local_decoder.xml` & `local_rules.xml` (`0660`).
  - Tự động dọn cache `queue/vd/*`, `queue/vd_updater/*` khi `vulnerability-detection=no`; dọn `queue/indexer` và tạo `filebeat/down` trong s6 khi `indexer=no`.
  - Xoay dọn file archive xoay vòng cũ hơn `ARCHIVE_RETENTION_DAYS` (mặc định `14` ngày), giữ nguyên `archives.json` active.
  - Xóa các file `*.pid` tồn đọng trong `/var/ossec/var/run` trước `wazuh-control start` (giữ `*.state`) để ngăn lỗi trùng PID làm bỏ qua `wazuh-analysisd` sau mất điện.

## 2. Wazuh Active Response Custom Scripts (`configs/wazuh/active-response/`)

- Thêm 4 script Python thuần stdlib (`0750`, đọc JSON stdin qua `readline()` tương thích pipe mở của `wazuh-execd`):
  - `quarantine-file`: Di chuyển tệp nghi vấn vào `/var/ossec/quarantine/` (`0700`), khóa quyền `0000`, ghi `.meta.json` kèm SHA-256, chặn đụng vào đường dẫn hệ thống cốt lõi.
  - `kill-process`: Dừng tiến trình theo PID/tên (`SIGTERM` → `SIGKILL`), bảo vệ PID `<= 1`, tiến trình tổ tiên, shell chung và daemon hệ thống/Wazuh/Docker.
  - `isolate-endpoint` & `unisolate-endpoint`: Tạo/gỡ 2 chain `iptables` riêng (`WAZUH_ISO_IN`, `WAZUH_ISO_OUT`) không ảnh hưởng Docker chains; giữ thông loopback, Wazuh Manager (`1514`/`1515`) và SSH quản trị trước khi `DROP` các kết nối còn lại.

## 3. Kiểm thử tự động

- Thêm `tests/test_wazuh_config.py` và `tests/test_wazuh_ar_scripts.py`.
- Kết quả `python3 -m unittest discover -s tests -v`: **39/39 tests OK**.

---

## Changelog (so với commit `ece381e`)

- **Branch:** `scene`
- **Commit trước:** `ece381e` — `feat(ui): standardize icons to local Lucide bundle and add change.md`
- **Mục tiêu:** Xây dựng module đánh giá độc lập (Alert Triage Benchmark) theo yêu cầu thu thập 200–300 cảnh báo thực tế từ lab Wazuh, đánh giá hiệu quả lọc cảnh báo giả (False Positive Reduction), tỷ lệ bỏ sót cảnh báo thật (Missed True Alerts / FNR), và đo lường thời gian phản hồi (Latency) của AI Agent so với 2 Baseline luật tĩnh Wazuh.
- **Ràng buộc tuân thủ:**
  - **Feature Freeze trên `agent/`:** Tuyệt đối không chỉnh sửa bất kỳ file nào trong thư mục `agent/` (0 files modified).
  - **Ngôn ngữ:** Python thuần (stdlib + `requests`), không cài thêm thư viện/framework AI ngoài.

### 1. Cấu trúc thư mục mới `benchmark/`

- `benchmark/common.py`:
  - Trình nạp biến môi trường `.env` bằng Python thuần (không dùng thư viện ngoài).
  - Tự động thiết lập `SOC_DISABLE_STATE_PERSISTENCE=1` để cô lập hoàn toàn trạng thái thực thi khỏi môi trường production/runtime.
  - Bộ phân tích timestamp chuẩn hóa hỗ trợ cả ISO 8601 (`YYYY-MM-DDTHH:MM:SS.sss+0700`, `Z`) lẫn Wazuh legacy format (`YYYY/MM/DD HH:MM:SS`).
  - Hàm chuẩn hóa nhãn `normalize_verdict()` chuyển đổi linh hoạt nhãn từ LLM / controller (`TRUE_POSITIVE`, `FALSE_POSITIVE`, `BENIGN`, `MALICIOUS`, v.v.) về nhãn chuẩn `TRUE_POSITIVE` hoặc `FALSE_POSITIVE`.
  - Bộ tiện ích đọc/ghi JSONL an toàn, hỗ trợ flush và `os.fsync` ghi nhận từng dòng xuống đĩa ngay lập tức.
- `benchmark/extract_alerts.py` (Script 1):
  - Trích xuất cảnh báo từ file `alerts.json` (hoặc copy từ volume `soc-siem`).
  - Tái sử dụng chính xác bộ lọc từ `agent/watchers/tailers.py` (ngưỡng `rule.level >= 6`, nhóm luật an ninh `security_rule_groups`, sự kiện FIM thêm/sửa file có hash sha256/md5, loại trừ noise `agent/controller`).
  - Hỗ trợ lọc theo khung thời gian (`--start`, `--end`) và gán nhãn hàng loạt (`--default-label`, `--scenario`).
  - Cơ chế lấy mẫu đa dạng hóa (`--max-per-rule`, mặc định 12 mẫu/rule) dựa trên tuple đặc trưng `(srcip, syscheck.path, agent.name)` và `full_log`, tránh việc một rule spam áp đảo tập dữ liệu.
  - Hỗ trợ cờ `--append` để gộp nhiều đợt trích xuất (đợt tấn công và đợt hoạt động lành) vào chung một file dữ liệu (`dataset_raw.jsonl`), tự động tăng tiến mã định danh mẫu `BM-XXXX` và loại trùng lặp `alert_id`.
- `benchmark/run_benchmark.py` (Script 2):
  - Replay đánh giá offline tập dữ liệu đã gán nhãn mà không gửi cảnh báo giả lên luồng realtime.
  - **Chế độ Dry-Run an toàn tuyệt đối:** Sử dụng `DryRunSandbox` monkeypatch / mock toàn bộ các hàm SOAR thực thi (`tool_block_firewall_ip`, các hàm gọi pfSense API, Wazuh Active Response API, lưu Case DB). Giả lập phản hồi `[DRY-RUN] Simulated action succeeded` / `Thành công` mà KHÔNG chặn IP thật, KHÔNG gửi lệnh Active Response thật ra hệ thống lab.
  - **Cô lập trạng thái:** Khởi tạo lại `web.state.STATE` và reset `last_alert_time` cho từng mẫu để mỗi cảnh báo được đánh giá độc lập hoàn toàn, không bị ảnh hưởng bởi cooldown/deduplication.
  - **Bảo vệ Rate-limit Threat Intel:** Tận dụng file cache TI riêng biệt của benchmark (`benchmark/data/ti_benchmark_cache.json`). Khi gặp lỗi mạng hoặc 429 Rate Limit từ VirusTotal/AbuseIPDB, tự động gán cờ `ti_rate_limited: true` thay vì làm gián đoạn script.
  - **Checkpoint & Resume:** Ghi kết quả từng mẫu ngay lập tức vào `benchmark/results/predictions_<run_name>.jsonl`. Cho phép resume an toàn khi gặp sự cố, tự động bỏ qua các mẫu đã chạy.
  - Đo thời gian xử lý chính xác đến microsecond bằng `time.perf_counter()`.
- `benchmark/evaluate_report.py` (Script 3):
  - Phân tích và tính toán ma trận nhầm lẫn (Confusion Matrix: TP, FP, TN, FN) kèm thống kê số ca UNKNOWN/ERROR.
  - Tính 3 chỉ số cốt lõi:
    1. **Tỷ lệ giảm cảnh báo giả (False Positive Reduction Rate):** $\text{TN} / (\text{TN} + \text{FP}) \times 100\%$.
    2. **Số lượng & Tỷ lệ bỏ sót cảnh báo thật (Missed True Alerts / FNR):** $\text{FN}$ và $\text{FN} / (\text{TP} + \text{FN}) \times 100\%$.
    3. **Thời gian xử lý mỗi cảnh báo (Latency):** Trung bình (Mean), Trung vị (Median / P50), và Percentile 95 (P95).
  - Bổ sung các chỉ số học máy tiêu chuẩn: Accuracy, Precision, Recall, F1-Score.
  - Đối sánh trực tiếp với 2 Baseline luật tĩnh Wazuh:
    - **Baseline 1 (Wazuh mặc định, rule level >= 6):** Coi tất cả các cảnh báo được sinh ra là True Positive (FP Reduction = 0%, Missed TP = 0%).
    - **Baseline 2 (Wazuh siết ngưỡng cứng, rule level >= 10):** Chỉ coi các cảnh báo có level >= 10 là True Positive, còn lại coi là False Positive để phản ánh sự đánh đổi đánh rơi cảnh báo thật của luật tĩnh.
  - Xuất báo cáo khoa học định dạng Markdown (`benchmark/results/report_<run_name>.md`) chi tiết theo từng kịch bản (`scenario_group`).
  - Xuất file danh sách mẫu AI đoán sai (`benchmark/results/errors_<run_name>.csv`) hỗ trợ phân tích nguyên nhân và tối ưu prompt cho vòng sau.
- `benchmark/README.md`:
  - Tài liệu hướng dẫn đầy đủ quy trình trích xuất cảnh báo từ container `soc-siem`, gán nhãn kiểm chứng thủ công, thực thi dry-run replay và tạo báo cáo tổng hợp.
- `benchmark/data/.gitkeep` & `benchmark/results/.gitkeep`:
  - Thư mục lưu trữ tập dữ liệu và kết quả benchmark.

---

### 2. Kiểm thử tự động (`tests/test_benchmark_pipeline.py`)

- Xây dựng 4 bộ test suite toàn diện kiểm tra toàn bộ luồng benchmark mà không cần gọi API ngoài hay Ollama:
  1. `TestBenchmarkCommon`: Kiểm tra phân tích timestamp, bộ nạp `.env`, hàm chuẩn hóa verdict và ghi JSONL an toàn.
  2. `TestExtractAlerts`: Kiểm tra logic lọc cảnh báo (level, group, FIM), giới hạn đa dạng hóa `--max-per-rule`, và cơ chế append tăng dần ID.
  3. `TestRunBenchmarkDryRun`: Kiểm tra cơ chế DryRunSandbox cô lập hoàn toàn pfSense / Wazuh AR, ghi nhận tools_called, xử lý fallback khi gặp rate-limit TI, và cơ chế checkpoint resume.
  4. `TestEvaluateReport`: Kiểm tra tính toán ma trận nhầm lẫn, các chỉ số FP Reduction, Missed True Alerts, thống kê Latency, tính toán Baseline 1 & 2, và xuất báo cáo Markdown / CSV.
- Kết quả kiểm thử: **32/32 tests PASSED** (toàn bộ 28 test cũ của hệ thống + 4 test suites mới của benchmark).

---

## Changelog (so với commit `e37db67`)

- **Branch:** `scene`
- **Commit trước:** `e37db67` — `feat(contingency-room): active controls single source of truth, orphan/drift reconciliation, and safety gate`
- **Mục tiêu:** Chuẩn hóa toàn bộ hệ thống icon giao diện Web SOC sang **Lucide Icons (`lucide@1.73.0`)** lưu cục bộ, thay thế các `<svg>` tự chế và emoji trên UI controls để đảm bảo tính đồng bộ trên mọi hệ điều hành và hoạt động offline.

### 1. File mới thêm

- `agent/web/static/vendor/lucide.min.js`: Bundle UMD `lucide@1.73.0` (`487 KB`, `2,355` icons) phục vụ trực tiếp từ `/static/vendor/lucide.min.js`, không phụ thuộc CDN.

### 2. Core & Khởi tạo Frontend

- `agent/web/static/js/core/utils.js`:
  - Thêm `_toLucidePascalName(name)`, `renderIcon(name, cls, extraAttrs)` để dựng inline `<svg>` trực tiếp từ `window.lucide.icons` cho các vùng DOM cập nhật theo chu kỳ polling `1500ms`.
  - Thêm `initLucideStaticIcons(root)` để hydrate các thẻ `<i data-lucide="...">` tĩnh qua `lucide.createIcons()`.
- `agent/web/static/js/core/shell.js`:
  - Cập nhật `updateThemeButton()` dùng `renderIcon('moon' | 'sun', 'w-3.5 h-3.5')` thay cho emoji `🌙`/`☀️`.
- `agent/web/static/js/app.js`:
  - Gọi `initLucideStaticIcons()` trong `initAppShell()` khi khởi tạo trang.

### 3. Giao diện HTML (`agent/web/templates/index.html`)

- Nạp `<script src="/static/vendor/lucide.min.js"></script>` trước `store.js`.
- Thay thế **11 thẻ `<svg>` tự chế** (logo Sidebar, nút thu gọn/mở menu, 5 mục điều hướng Sidebar, nút menu mobile, kính lúp Global Search, biểu tượng War Room) bằng `<i data-lucide="...">`.
- Thay thế toàn bộ emoji trên các thành phần điều khiển UI:
  - Topbar (`eraser`, `zap`, `#theme-toggle-icon`), Hero buttons (`folder-open`, `siren`), 4 KPI Dashboard (`radio`, `flame`, `check-circle-2`, `shield`), Active Topology (`globe`, `flame`, `search`, `monitor`, `brain`).
  - War Room header & subtabs (`tag`, `plus`, `trash-2`, `x`, `sparkles`, `bar-chart-3`, `message-square`, `scale`, `folder-open`, `inbox`, `bot`, `gavel`).
  - Tiêu đề & ô tìm kiếm Cases / Assets / MISP (`folder-open`, `monitor`, `database`, `refresh-cw`, `link-2`, `search`, `x`), bỏ emoji khỏi `<option>` trong form Decisions.
  - Modal `#modal-confirm-revert` (`triangle-alert`, `x`, `undo-2`).
  - Giữ nguyên biểu đồ sóng hoạt động `#dashboard-wave-svg`.

### 4. Các Module UI (`agent/web/static/js/modules/`)

- `dashboard.js`: Đồng bộ icon nút `Giả Lập Alert` (`loader-2` / `zap`), `Xóa Blocklist` (`loader-2` / `eraser`), danh sách `#st-blocked` (`flame`, `shield`), trạng thái rỗng `#decision-box` (`shield-check`), và các badge MITRE / Threat Intel / Wazuh Active Response (`shield`, `globe`, `shield-alert`).
- `misp.js`: Đồng bộ spinner `loader-2` trên nút `Cập Nhật Feed Từ OSINT` khi đang sync.
- `cases.js`: Đồng bộ icon nút thao tác Case (`link-2`, `unlock`, `lock`, `waypoints`, `refresh-cw`, `scroll-text`, `chevron-up`, `chevron-down`, `siren`), đổi chú thích màu Kill-Chain sang chấm màu Tailwind (`w-2 h-2 rounded-full`), giữ nguyên đồ thị tương tác `renderAttackGraphSvg`.
- `assets.js`: Đồng bộ badge containment (`shield-alert`), cảnh báo orphan (`triangle-alert`), nút liên kết Decision (`link-2`), và các nút `Sửa` (`pencil`), `Xóa` (`trash-2`), `Lưu` (`save`).
- `rooms.js`: Đồng bộ 8 thẻ KPI Board (`unplug`, `scale`, `undo-2`, `clipboard-list`, `shield-alert`, `flame`, `ban`, `crosshair`), thẻ Case trên Board (`building-2`, `user`, `file-text`, `scale`, `x`), nút & banner trạng thái AI (`loader-2`, `bot`, `cpu`), banner cảnh báo Safety Gate (`triangle-alert`, `siren`), và toàn bộ badge/nút trên danh sách Decisions (`clock`, `shield`, `bot`, `refresh-cw`, `triangle-alert`, `hourglass`, `check`, `x`, `rotate-ccw`, `undo-2`).

### 5. Kiểm thử & Xác minh

- Kiểm tra 56 tên icon Lucide sử dụng trong HTML & JS đều tồn tại trong `lucide@1.73.0` (`Missing icons: []`).
- Kiểm tra cú pháp `node --check` cho toàn bộ 9 file JS dưới `agent/web/static/js/`: **Pass**.
- Chạy bộ test `python3 -m unittest discover -s tests -v`: **28/28 tests OK**.
- Kiểm tra HTTP thực tế `GET /` và `GET /static/vendor/lucide.min.js` trả về HTTP `200`.
