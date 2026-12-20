# Kịch bản Demo Tấn Công Toàn Diện (4 Màn — Phù Hợp Edit Video 5 Phút)

Kịch bản này mô phỏng trọn vẹn một chuỗi tấn công đi từ ngoài mạng WAN vào sâu trong cả **Linux Server** lẫn **Windows 10**, kích hoạt đầy đủ các tính năng hiện có của lab: **Suricata IDS + pfSense Auto-Block**, **Multi-tier Threat Intelligence** (CIRCL → Hybrid Analysis v2 → VirusTotal), **Phản ứng Endpoint 2 pha** (`release_isolation` vs `keep_isolated`), **Liên kết đa miền `INC-0001`**, **Safety Gate** và **Contingency Room + Human Confirmation Gate**.

---

## 1. Sơ đồ Lab & Phân vai các máy

| Máy / Thành phần | IP trong Lab | Agent ID / Asset | Vai trò trong kịch bản demo |
| :--- | :--- | :--- | :--- |
| **Kali Attacker (WAN)** | `192.168.63.x`<br>IP phụ Màn 3: `192.168.63.199` | Ngoại vi | Chạy [demo_kali_attack.sh](file:///home/oem/mini-soc-docker/outdocs/demo-kit/demo_kali_attack.sh) từ IP chính (bị pfSense khóa ở Màn 1), và mở listener phụ ở `192.168.63.199` làm đích kết nối tách biệt cho công cụ Red Team ở Màn 3. |
| **pfSense Firewall + Suricata IDS** | WAN `192.168.63.134`<br>Mgmt `192.168.171.2` | `ASSET-0001` | NAT all port về `192.168.214.10`; Suricata phát hiện tấn công (`rule 100200`); nhận API chặn IP vào Alias `SOC_BLOCKLIST`. |
| **Wazuh SIEM & SOC AI Web GUI** | `192.168.171.34:8080`<br>(Wazuh API `:55000`) | `000` / `ASSET-0002` | Thu thập log, chạy Qwen LLM + Multi-tier TI + Safety Gate + Correlation + Web GUI (`http://192.168.171.34:8080`). |
| **Victim Linux Server (Ubuntu)** | `192.168.214.10` | `002` / `ASSET-0003` | Chạy DVWA (`:80`) & Juice-Shop (`:3000`). Nơi **thả tĩnh mẫu mã độc tương thích Linux** (ELF / PHP Webshell: `/tmp/stage1_linux_payload.bin`, tuyệt đối không thực thi) → demo **Màn 2A: Hybrid Analysis v2 + `INC-0001` + Phase 2 `release_isolation`** + test file sạch **CIRCL**. |
| **Victim Windows 10** | `192.168.45.10` / `.17`<br>(user: `victim2`) | `003` / `ASSET-0004` | Đóng 2 màn liên tiếp đúng môi trường Windows:<br>1) **Màn 2B**: thả tĩnh `C:\Users\victim2\Downloads\wannacry.bin` (giữ đuôi `.bin`, không chạy) → **Hybrid Analysis v2 (`MALICIOUS` - WannaCry) + `quarantine-file.exe` + Phase 2 `release_isolation`** (mở lại đủ 3 profile Firewall).<br>2) **Màn 3** (tuân thủ [scriptmuc3.md](file:///home/oem/mini-soc-docker/outdocs/scriptmuc3.md)): chạy [Invoke-LabStage3.ps1](file:///home/oem/mini-soc-docker/outdocs/demo-kit/Invoke-LabStage3.ps1) qua PowerShell `-EncodedCommand` (`T1059.001`) chạy `nc.exe` từ `Downloads` nối về `192.168.63.199` → **`tool_decode_base64` (UTF-16LE) + TI cộng đồng (Hybrid Analysis v2 / VT, không nạp tay MISP) + `!kill-process` + `quarantine-file.exe` + Phase 2 `keep_isolated`** + mở cô lập qua Human Gate. |

---

## 2. Checklist Pre-flight & An toàn Lab (Làm trước khi bấm quay)

### 2.1. An toàn bắt buộc khi dùng mẫu thật trong Lab
- Mẫu **Linux tĩnh** (`/opt/lab-staging/linux_payload.bin` → `/tmp/stage1_linux_payload.bin`, dùng mẫu Linux ELF hoặc PHP Webshell): **tuyệt đối KHÔNG cấp quyền chạy (`chmod +x`) và KHÔNG thực thi**.
- Mẫu **WannaCry thật lấy từ ANY.RUN** chỉ dùng để **thả tĩnh trên Windows 10** (`C:\LabStaging\wannacry.bin` → `C:\Users\victim2\Downloads\wannacry.bin`), **giữ nguyên đuôi `.bin`, tuyệt đối KHÔNG đổi sang `.exe` và KHÔNG kích hoạt thực thi** (không double-click, không chạy qua terminal/PowerShell).
- Chụp **Snapshot** sạch cho cả `victim-linux-server` và `victim-windows-10`.
- Tắt **Shared Folders**, **Drag & Drop**, **Copy-Paste file** giữa Host thật và VM trong cài đặt VMware/VirtualBox.
- Không giải nén mẫu thật trên máy Host:
  - Trên Linux VM: đưa file zip (password `infected`) vào thẳng `/opt/lab-staging/` (**ngoài** danh sách FIM `/tmp,/var/tmp,/home`) và giải nén ra `/opt/lab-staging/linux_payload.bin` với quyền `0644`.
  - Trên Windows 10 VM: cấu hình loại trừ Windows Defender trước (mục 2.2), sau đó đưa file zip WannaCry (password `infected`) vào thẳng `C:\LabStaging\` (**ngoài** thư mục FIM `Downloads`) và giải nén ra `C:\LabStaging\wannacry.bin`.

### 2.2. Cài đặt & kiểm tra sống Active Response (trước giờ quay)
1. **Trên `victim-linux-server` (`Agent 002`)**: bảo đảm đã chạy `install.sh` trong [client-settings/victim-linux-server](file:///home/oem/mini-soc-docker/client-settings/victim-linux-server) và bật Realtime FIM cho `/tmp,/var/tmp,/home` theo [ossec.conf](file:///home/oem/mini-soc-docker/client-settings/victim-linux-server/ossec.conf#L217-L224).
2. **Trên `victim-windows-10` (`Agent 003`)**: chạy lại `build-and-install.ps1` trong [client-settings/victim-windows-10](file:///home/oem/mini-soc-docker/client-settings/victim-windows-10) để biên dịch đủ 5 file `.exe` Active Response (bao gồm bản `quarantine-file.exe` mới nhất có `MoveFileWithLockRecovery` tự xử lý handle đang mở của tiến trình bị khóa); kiểm tra user đăng nhập đúng là `victim2`.
3. **Test thông mạch Wazuh AR** từ máy SOC Server (`192.168.171.34`):
   ```bash
   python3 client-settings/test_active_response.py --check-agents
   python3 client-settings/test_active_response.py --agent 002 --quarantine-file /tmp/test_ar.txt --restore-file /tmp/test_ar.txt
   python3 client-settings/test_active_response.py --agent 003 --quarantine-file 'C:\Users\victim2\Downloads\test_ar.txt' --restore-file 'C:\Users\victim2\Downloads\test_ar.txt' --include-isolation
   ```
4. **Chuẩn bị mẫu Màn 2B (`wannacry.bin`) & công cụ Red Team Màn 3 trên Windows 10 (Hướng 2 — không nạp tay MISP Vault)**:
   - Chuẩn bị sẵn 2 tệp trong thư mục staging ngoài FIM trên Windows 10 (`C:\LabStaging\`): `C:\LabStaging\wannacry.bin` (dùng cho thả tĩnh Màn 2B) và [Invoke-LabStage3.ps1](file:///home/oem/mini-soc-docker/outdocs/demo-kit/Invoke-LabStage3.ps1) + công cụ Red Team không phá dữ liệu (`nc.exe`) theo đúng [scriptmuc3.md](file:///home/oem/mini-soc-docker/outdocs/scriptmuc3.md) (dùng cho Màn 3).
   - Trên VM Windows 10, thêm loại trừ Windows Defender cho `C:\LabStaging`, `C:\Users\victim2\Downloads` và `C:\Program Files (x86)\ossec-agent\quarantine` để Defender không tự xóa `wannacry.bin` hoặc `nc.exe` trước khi Wazuh FIM & Active Response xử lý.
   - Gắn thêm IP phụ `192.168.63.199/24` trên máy Kali để làm listener tách biệt cho Màn 3 (tránh bị rule chặn IP Kali chính ở Màn 1 cắt từ đầu).
   - Kiểm tra trước SHA-256 của cả mẫu thả tĩnh (`linux_payload.bin`, `wannacry.bin`) lẫn công cụ Red Team (`nc.exe`) trên SOC Server để chắc chắn nguồn TI công khai bên ngoài (Hybrid Analysis v2 hoặc VirusTotal) trả về `VERDICT: MALICIOUS` **mà không cần nạp tay vào MISP Vault**:
     ```bash
     docker exec soc-ai-agent python3 -c "from tools.threat_intel_tools import tool_check_file_hash; print(tool_check_file_hash('<SHA256_MAU_HOAC_CONG_CU>'))"
     ```
     *(Lưu ý: nếu muốn cảnh quay trên Web GUI hiển thị lượt gọi API TI tươi thay vì lấy từ RAM cache `TI_CACHE`, khởi động lại container `soc-ai-agent` sau bước verify trên.)*
5. **Xác nhận ngưỡng Alert Windows 10 (`level >= 6`) & FIM thả tĩnh Màn 2B**:
   - Trên log thật thu từ `victim-windows-10` ([alerts_27.json](file:///home/oem/mini-soc-docker/benchmark/data/alerts_27.json)), lệnh PowerShell `-EncodedCommand` đã kích hoạt sẵn `Rule 92057` (`level 12`) và việc PowerShell tạo tệp `.exe` trong `Downloads` đã kích hoạt `Rule 92203` (`level 6`) — cả hai đều vượt qua ngưỡng lọc `WAZUH_MIN_ALERT_LEVEL >= 5` và điều kiện `level >= 6` tại [tailers.py](file:///home/oem/mini-soc-docker/agent/watchers/tailers.py#L368-L372).
   - Với Màn 2B (thả tĩnh `wannacry.bin` vào `Downloads` không qua PowerShell), Wazuh SIEM đã bật custom rule `100301` / `100302` trong `local_rules.xml`, `tailers.py` trích xuất đường dẫn từ `full_log`, và `unisolate-endpoint.exe` khôi phục đồng bộ cả 3 profile Windows Firewall khi AI gọi `release_isolation`.
   - Sau khi test nháp thành công, bấm **Reset Demo State** trên Web GUI và revert về snapshot sạch.

---

## 3. Kịch bản quay chi tiết 4 Màn (Bố cục video ~5 phút)

| Màn | Thời lượng (sau edit) | Nội dung chính | Tính năng hệ thống được phô diễn |
| :--- | :--- | :--- | :--- |
| **Màn 1** | `0:00 – 1:10` | Kali quét & tấn công Web vào `192.168.63.134` | Suricata IDS, Network Case (`CASE-0001`), TI IP, MITRE, pfSense `SOC_BLOCKLIST` |
| **Màn 2A** | `1:10 – 1:50` | Rơi mẫu Linux tĩnh (`linux_payload.bin`) trên Ubuntu + Liên kết `INC-0001` | Realtime FIM, Hybrid Analysis v2 (`MALICIOUS`), Cross-Domain Correlation `INC-0001`, Phase 1 + Phase 2 `release_isolation` |
| **Màn 2B** | `1:50 – 2:30` | Thả tĩnh `wannacry.bin` trên Windows 10 (`Downloads`) | Realtime FIM (`100302`), Hybrid Analysis v2 (WannaCry `MALICIOUS`), `quarantine-file.exe` + Phase 2 `release_isolation` (mở lại đủ 3 profile Firewall) |
| **Màn 3** | `2:30 – 3:50` | Thực thi `T1059.001` Base64 + `nc.exe` trên Win10 ([Invoke-LabStage3.ps1](file:///home/oem/mini-soc-docker/outdocs/demo-kit/Invoke-LabStage3.ps1)) | Sysmon (`Rule 92057`, `92203`) + FIM, `tool_decode_base64` (UTF-16LE), Hybrid Analysis v2 / VT (không nạp tay MISP), `!kill-process` cắt phiên C2 + `quarantine-file.exe`, Phase 2 `keep_isolated` |
| **Màn 4** | `3:50 – 5:00` | Test CIRCL Clean + Tác chiến Contingency Room & Human Gate | Safety Gate (`VERDICT: CLEAN`), Tab Assets/Cases/Decisions, `@ai` War Room, `pending_revert_proposal`, Modal xác nhận mở cô lập |

---

### Màn 1 — Tấn công Web từ WAN & Tự động khóa IP trên pfSense
1. **Trên Kali (`192.168.63.x`)**:
   - Đẩy file [demo_kali_attack.sh](file:///home/oem/mini-soc-docker/outdocs/demo-kit/demo_kali_attack.sh) sang Kali (`chmod +x demo_kali_attack.sh`), chạy:
     ```bash
     ./demo_kali_attack.sh 192.168.63.134
     ```
   - Bấm **Enter** để chạy Chặng 1: Nmap quét nhanh các cổng `22,80,443,3000,8080` + curl gửi payload SQLi vào Juice-Shop (`:3000`), traversal & Command Injection vào DVWA (`:80`).
2. **Quan sát Web GUI (`http://192.168.171.34:8080`)**:
   - Live Stream nhận alert Suricata (`rule 100200`) → tạo **`CASE-0001` (NETWORK)**.
   - AI gọi `tool_check_ip_reputation`, `tool_check_ip_context`, `tool_lookup_mitre_attack` (`T1046` / `T1190`) rồi tự động gọi `tool_block_firewall_ip` thêm IP Kali vào `SOC_BLOCKLIST`.
3. **Chốt bằng chứng trên Kali**:
   - Đợi ~15–20s rồi bấm **Enter** lần 2 trong `demo_kali_attack.sh` → các lệnh `curl` tới `:80` và `:3000` đều **timeout / bị drop** ngay lập tức.

---

### Màn 2A — Mẫu Linux tĩnh trên Ubuntu (`Agent 002`), Liên kết `INC-0001` & Mở mạng giữ file (`release_isolation`)
1. **Thao tác thả mẫu Linux tĩnh**:
   - Nếu DVWA Command Injection trong `demo_kali_attack.sh` đã tự chép được `/opt/lab-staging/linux_payload.bin` → `/tmp/stage1_linux_payload.bin` thì không cần làm gì thêm.
   - Nếu script báo cần chạy dự phòng (ví dụ DVWA chưa login/init DB), chạy ngay trên terminal **Victim Linux**:
     ```bash
     cp /opt/lab-staging/linux_payload.bin /tmp/stage1_linux_payload.bin
     ```
     *(Nên thực hiện trong vòng 1–2 phút sau Màn 1 để nằm gọn trong cửa sổ liên kết đa miền 30 phút.)*
2. **Quan sát Web GUI**:
   - Realtime FIM phát hiện file mới kèm SHA-256 của mẫu Linux → mở **`CASE-0002` (ENDPOINT)**.
   - **Multi-tier TI Waterfall** chạy CIRCL (`404`) → trúng **Hybrid Analysis API v2 (`HTTP 200`, `VERDICT: MALICIOUS`)**.
   - **Phase 1 Fast Containment**: cách ly `/tmp/stage1_linux_payload.bin` và tạm cô lập mạng Agent `002`.
   - **Phase 2 Adaptive Containment**: vì không có tiến trình thực thi từ file này (`is_pure_static_fim = True` trong [controller.py](file:///home/oem/mini-soc-docker/agent/core/controller.py#L435-L461)), AI gọi **`release_isolation`** (mở lại mạng Web Server, **vẫn giữ cách ly file**).
   - **Cross-Domain Correlation** ([case_manager.py](file:///home/oem/mini-soc-docker/agent/core/case_manager.py#L838-L940)) khớp NAT `192.168.63.134 -> 192.168.214.10` → gộp `CASE-0001` + `CASE-0002` thành **Incident Cha `INC-0001` (CRITICAL)**.
3. **Chốt bằng chứng trên Linux**:
   ```bash
   ls -la /tmp/stage1_linux_payload.bin /var/ossec/quarantine/
   ```
   → Thấy `/tmp/stage1_linux_payload.bin` đã biến mất và nằm trong `/var/ossec/quarantine/` với quyền `----------` (`000`) kèm file `.meta.json`.

---

### Màn 2B — Thả tĩnh `wannacry.bin` trên Windows 10 (`Agent 003`) & Mở mạng giữ file (`release_isolation`)
1. **Thao tác thả tĩnh mẫu WannaCry trên Victim Windows 10 (`victim2`)**:
   - Chạy đúng 1 lệnh copy vào thư mục FIM `Downloads` (**giữ nguyên đuôi `.bin`, tuyệt đối không đổi `.exe` và không chạy**):
     ```powershell
     Copy-Item C:\LabStaging\wannacry.bin C:\Users\victim2\Downloads\wannacry.bin
     ```
   - Chờ Web GUI xử lý xong Màn 2B và mở lại mạng cho Agent `003` rồi mới chuyển sang Màn 3.
2. **Quan sát Web GUI**:
   - Realtime FIM trên Agent `003` (`100302` / `Rule 554`) phát hiện `C:\Users\victim2\Downloads\wannacry.bin` kèm SHA-256 thật của WannaCry → mở **`CASE-0003` (ENDPOINT)** trên Windows 10.
   - **Multi-tier TI Waterfall** chạy CIRCL (`404`) → trúng **Hybrid Analysis API v2 (`HTTP 200`, `VERDICT: MALICIOUS` - WannaCry)**.
   - **Phase 1 Fast Containment**: chạy `quarantine-file.exe` đưa `wannacry.bin` vào `C:\Program Files (x86)\ossec-agent\quarantine\` (khóa ACL `icacls`) và `isolate-endpoint.exe` tạm cô lập Windows Firewall trên Agent `003`.
   - **Phase 2 Adaptive Containment**: vì tệp `.bin` chỉ nằm tĩnh chưa có tiến trình thực thi (`is_pure_static_fim = True`), AI gọi **`release_isolation`** → `unisolate-endpoint.exe` khôi phục cả 3 profile Windows Firewall về trạng thái mở mạng, **vẫn giữ cách ly file `wannacry.bin`**.
3. **Chốt bằng chứng trên Windows 10**:
   ```powershell
   dir C:\Users\victim2\Downloads\wannacry.bin
   dir "C:\Program Files (x86)\ossec-agent\quarantine\"
   ```
   → `wannacry.bin` đã biến mất khỏi `Downloads`, nằm an toàn trong `quarantine\` kèm `.meta.json`, và Windows 10 ping thông mạng trở lại để sẵn sàng chạy Màn 3.

---

### Màn 3 — Chạy `T1059.001` Base64 + Công cụ Red Team thật trên Windows 10 & Khóa cứng `keep_isolated`
1. **Điều kiện chuyển tiếp từ Màn 2B & Chuẩn bị trên Kali phụ (`192.168.63.199`) / Victim Windows 10 (`victim2`)**:
   - Đảm bảo Agent `003` đã hoàn tất `release_isolation` ở Màn 2B (Windows 10 không còn bị isolate). Do Màn 3 thả `C:\Users\victim2\Downloads\nc.exe` (khác đường dẫn và SHA-256 với `wannacry.bin`), sự kiện đi qua không bị chặn bởi cooldown FIM 60s theo cặp `(agent, path)`; đồng thời tổng số lần tự động containment (Linux Màn 2A + Win10 Màn 2B + Win10 Màn 3 = 3) vẫn nằm gọn dưới ngưỡng giới hạn 5 lần/300s.
   - Trên Kali, mở sẵn listener lắng nghe trên IP phụ `192.168.63.199` (tách biệt với IP Kali chính đã bị pfSense khóa ở Màn 1).
   - Trên Windows 10, chạy [Invoke-LabStage3.ps1](file:///home/oem/mini-soc-docker/outdocs/demo-kit/Invoke-LabStage3.ps1) theo đúng [scriptmuc3.md](file:///home/oem/mini-soc-docker/outdocs/scriptmuc3.md): lệnh PowerShell `-EncodedCommand` (`T1059.001`) đưa **1 tệp duy nhất** (`nc.exe` đã có sẵn chữ ký `MALICIOUS` trên Hybrid Analysis v2 / VirusTotal) vào `C:\Users\victim2\Downloads\` và khởi chạy kết nối phiên về `192.168.63.199`.
   - Quay nhanh cửa sổ Kali phụ cho thấy phiên kết nối từ Windows 10 đã thiết lập thành công.
2. **Quan sát Live trên Windows 10 & Web GUI**:
   - Sysmon bắt `powershell.exe -EncodedCommand <Base64>` (`Rule 92057` Lv.12) + FileCreate trong `Downloads` (`Rule 92203` Lv.6); Realtime FIM bắt tệp mới kèm SHA-256 thật → mở **`CASE-0004` (ENDPOINT)**.
   - AI gọi **`tool_decode_base64`** (tự giải mã sạch chuẩn UTF-16LE tại [analysis_tools.py](file:///home/oem/mini-soc-docker/agent/tools/analysis_tools.py#L30-L58)), Multi-tier TI vượt qua MISP/CIRCL sang **Hybrid Analysis v2 / VirusTotal** trả `VERDICT: MALICIOUS` trực tiếp từ nguồn cộng đồng (không qua MISP Vault).
   - **Phase 1**: Theo thứ tự đã cập nhật trong [wazuh_tools.py](file:///home/oem/mini-soc-docker/agent/tools/wazuh_tools.py#L196-L220), hệ thống gọi `!kill-process` **trước** `!quarantine-file` — **`kill-process.exe` bắn tắt tiến trình đang chạy ngay trên màn hình làm phiên bên Kali phụ đứt kết nối tức thì**, tiếp đó `quarantine-file.exe` (tích hợp `MoveFileWithLockRecovery`) di chuyển chính tệp từ `Downloads` vào `C:\Program Files (x86)\ossec-agent\quarantine\` và khóa ACL `icacls`, rồi `isolate-endpoint.exe` khóa Windows Firewall.
   - **Phase 2**: Do có bằng chứng thực thi PowerShell/Sysmon → AI nâng trạng thái từ `release_isolation` ở Màn 2B sang khóa cứng **`keep_isolated` (`ISOLATED (LOCKED)`)**.
3. **Chốt bằng chứng trên Windows 10 & Kali phụ**:
   - Cửa sổ listener Kali phụ hiển thị phiên đã bị ngắt hoàn toàn; trên Windows 10, `dir C:\Users\victim2\Downloads\` cho thấy tệp đã biến mất và `dir "C:\Program Files (x86)\ossec-agent\quarantine\"` có file `.quarantined` + `.meta.json`.
   - Chạy `ping 192.168.45.1` và `ping 8.8.8.8` trên Windows 10 → báo lỗi mất kết nối hoàn toàn, trong khi trên SOC Web GUI Agent `003` vẫn duy trì kênh quản trị Wazuh `:1514`.

---

### Màn 4 — Safety Gate (CIRCL `CLEAN`) + Contingency Room `@ai` & Human Confirmation Gate
1. **Demo nhanh chống cô lập nhầm (CIRCL `VERDICT: CLEAN`)**:
   - Trên Victim Linux chạy 1 lệnh vô hại:
     ```bash
     cp /usr/bin/ls /tmp/system_clean_check
     ```
   - Realtime FIM báo `CASE-0005` → TI Tầng 1 **CIRCL Hashlookup** nhận diện tệp hệ thống chuẩn Ubuntu (`VERDICT: CLEAN`) → Safety Gate / Controller **không cách ly, không cô lập**, AI kết luận `FALSE POSITIVE`.
2. **Thao tác hoàn chỉnh trên SOC Web GUI**:
   - Tab **Assets**: chỉ rõ sự khác biệt giữa `ASSET-0003` (Linux — *Mở cô lập mạng, giữ cách ly file*) và `ASSET-0004` (Windows — *ISOLATED (LOCKED)*).
   - Tab **Cases** / **Incidents**: mở `INC-0001` → bấm **Escalate vào Contingency Room**, kéo thêm `CASE-0004` (Case Màn 3 đang bị `keep_isolated`) vào cùng phòng.
   - Tab **Decisions** trong phòng: cho thấy 3 Active Control đang hiệu lực (`BLOCK_IP` Kali, `QUARANTINE_FILE`, `ISOLATE_ENDPOINT` Agent `003`).
   - Khung chat phòng tác chiến, nhắn:
     ```text
     @ai Tóm tắt chuỗi tấn công và mở cô lập mạng cho Agent 003 vì đội kỹ thuật đã xử lý xong.
     ```
   - `@ai` phân tích dựa trên dữ liệu thật và **chỉ tạo `pending_revert_proposal`** (tuân thủ Human Confirmation Gate).
   - Bấm **Xác nhận Đảo ngược** → modal `#modal-confirm-revert` hiện rõ các Case ảnh hưởng → nhập lý do kiểm toán bắt buộc → `unisolate-endpoint.exe` chạy thật xuống Windows 10.
3. **Cảnh quay kết thúc**:
   - Quay lại Windows 10 chạy `ping 192.168.45.1` / `ping 8.8.8.8` → **Reply thông mạng bình thường**, quay lại Web GUI chỉ vào **Audit Log** (`CONTROL_REVERTED`).

---

## 4. Lưu ý xử lý nhanh nếu có trục trặc lúc quay & Cách reset để quay lại

- **Nếu Windows 10 bị Windows Defender xóa tệp kiểm thử trước khi Wazuh xử lý:** Thêm loại trừ Defender cho thư mục staging, `C:\Users\victim2\Downloads` và `C:\Program Files (x86)\ossec-agent\quarantine` trên VM lab trước khi quay.
- **Nếu Màn 1 pfSense chưa kịp chặn trong 15s:** Chờ thêm 10–15s vì Qwen cần 1–2 vòng suy luận + tra cứu TI IP trước khi gọi `tool_block_firewall_ip`.
- **Nếu muốn quay lại từ đầu sạch sẽ (take 2):**
  1. Trên Web GUI: bấm gỡ chặn IP trong tab **Decisions** (hoặc nút xóa blocklist / Reset Demo State).
  2. Trên Linux (`002`): xóa `/tmp/stage1_linux_payload.bin`, `/tmp/system_clean_check` và file còn sót trong `/var/ossec/quarantine/` (giữ lại `/opt/lab-staging/linux_payload.bin`, hoặc revert snapshot).
  3. Trên Kali (nếu có gắn IP phụ cho Màn 3): gỡ bằng `sudo ip addr del 192.168.63.199/24 dev <interface>`.
  4. Trên Windows (`003`): xóa tệp còn sót (`wannacry.bin` / `nc.exe`) trong `C:\Users\victim2\Downloads\` và `C:\Program Files (x86)\ossec-agent\quarantine\`, chạy `netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound` nếu chưa revert snapshot (vẫn giữ `C:\LabStaging\wannacry.bin` và `C:\LabStaging\nc.exe`, hoặc tốt nhất **revert snapshot** đã tạo ở Màn chuẩn bị).
