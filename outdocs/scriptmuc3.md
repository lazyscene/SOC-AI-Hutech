# Checklist giao việc viết Script Màn 3 (Windows 10 — Hướng 2: Công cụ Red Team thật + TI cộng đồng, không nạp tay MISP)

Tài liệu này là **đặc tả kỹ thuật & checklist kiểm tra an toàn** để người khác tự viết script cho **Màn 3 (Victim Windows 10, Agent `003`)** theo đúng **Hướng 2**: dùng PowerShell `-EncodedCommand` chạy một công cụ Red Team / dual-use phổ biến không tự phá dữ liệu (như `nc.exe` bản Windows hoặc `chisel`) nối phiên về IP listener phụ trên Kali trong lab, qua đó kích hoạt và chứng minh đồng thời cả 3 phản ứng Endpoint (`!kill-process` + `!quarantine-file` + Phase 2 `keep_isolated`) bằng Threat Intel công khai bên ngoài, **không nạp tay hash vào MISP Vault**.

---

## 1. Mục tiêu & phạm vi đúng của Hướng 2

- **Mục tiêu kỹ thuật:**
  - Chạy trên VM Victim Windows 10 (`Agent 003`, user `victim2`).
  - Dùng **1 công cụ Red Team / dual-use có sẵn chữ ký `MALICIOUS` trên Hybrid Analysis v2 hoặc VirusTotal v3** (ví dụ `nc.exe` hoặc `chisel`) để bỏ hoàn toàn việc nạp tay vào MISP Vault.
  - Khởi chạy thông qua **PowerShell `-EncodedCommand` (`T1059.001`)** theo mô hình **1 tệp duy nhất tại `C:\Users\victim2\Downloads\`**, duy trì một phiên kết nối sống về **IP listener phụ trên Kali** (ví dụ `192.168.63.199`, khác IP Kali chính đã bị pfSense khóa ở Màn 1).
  - Chứng minh trực quan cùng lúc: Sysmon bắt `Rule 92057` (Base64 PowerShell) + `Rule 92203` (`Downloads`), AI gọi `tool_decode_base64` giải mã UTF-16LE, TI cộng đồng trả `MALICIOUS`, `!kill-process` dừng tiến trình làm **đứt phiên bên listener Kali ngay trên màn hình**, `!quarantine-file` nhốt file và khóa ACL, và Phase 2 khóa cứng **`keep_isolated`**.
- **Giới hạn không được làm trong script:** Không dùng mã độc phá hoại (ransomware/wiper/worm), không tự sửa hệ thống hoặc tạo persistence vĩnh viễn ngoài phạm vi demo, không kết nối ra bất kỳ IP Public nào trên Internet.

---

## 2. Checklist đầu vào & giao diện script cần thiết kế

Script cần tách tối thiểu **2 chế độ** và hỗ trợ truyền tham số linh hoạt:

- [ ] **Tham số cấu hình cần có:**
  - Đường dẫn binary nguồn đặt ở thư mục staging **ngoài** vùng FIM (ví dụ `C:\LabStaging\nc.exe`).
  - Thư mục đích nằm **trong** vùng Realtime FIM (mặc định `C:\Users\victim2\Downloads\`) và tên tệp khi đưa vào thực thi.
  - Địa chỉ IP và cổng của listener phụ trên Kali (mặc định `192.168.63.199`, cổng lab nội bộ như `4444`).
- [ ] **Chế độ `Prepare` (Chuẩn bị & xác minh trước khi quay):**
  - Tạo sẵn thư mục staging (`C:\LabStaging\`) và kiểm tra thư mục `Downloads` của `victim2` tồn tại.
  - Kiểm tra binary công cụ Red Team đã có mặt tại đường dẫn staging.
  - Tính và in ra **SHA-256 chữ thường** của binary để người vận hành tự chạy lệnh kiểm tra TI ngoài trên SOC Server trước buổi quay (tuyệt đối **không** gọi API `/api/misp` để tự nạp kho nội bộ):
    ```bash
    docker exec soc-ai-agent python3 -c "from tools.threat_intel_tools import tool_check_file_hash; print(tool_check_file_hash('<SHA256_LOWERCASE>'))"
    ```
  - *(Ghi chú vận hành)*: nếu muốn quay cảnh Web GUI gọi API tươi thay vì lấy kết quả từ `TI_CACHE` trong RAM, khởi động lại container `soc-ai-agent` sau bước verify trên.
- [ ] **Chế độ `Run` (Kích hoạt Màn 3):**
  - In rõ lệnh gốc và chuỗi Base64 ra màn hình (để dễ đối chiếu khi quay video với kết quả giải mã của AI trên Web GUI) rồi mới thực thi PowerShell `-EncodedCommand`.

---

## 3. Checklist chuỗi hành vi bắt buộc khi script chạy `Run`

Để toàn bộ pipeline của `mini-soc-docker` kích hoạt đủ các tính năng theo Hướng 2, script khi chạy bắt buộc tạo ra đúng chuỗi hành vi sau:

1. [ ] **Gọi tiến trình `powershell.exe` con kèm `-EncodedCommand` chuẩn UTF-16LE Base64:**
   - Chuỗi lệnh trước khi mã hóa phải được convert sang **UTF-16LE** (`[Text.Encoding]::Unicode`) rồi Base64 đúng chuẩn PowerShell `-EncodedCommand`.
   - Khớp với `Rule 92057` (`Lv.12`: *Powershell.exe spawned a powershell process which executed a base64 encoded command* đã xác nhận trong [alerts_27.json](file:///home/oem/mini-soc-docker/benchmark/data/alerts_27.json)) và được `tool_decode_base64` giải mã sạch ký tự null qua `_decode_base64_bytes` ([analysis_tools.py](file:///home/oem/mini-soc-docker/agent/tools/analysis_tools.py#L30-L58)).
2. [ ] **Chép và thực thi cùng 1 tệp duy nhất trong `C:\Users\victim2\Downloads\`:**
   - Bên trong lệnh đã mã hóa: copy binary từ thư mục staging sang `C:\Users\victim2\Downloads\` (kích hoạt Sysmon `Rule 92203` Lv.6 + Wazuh Realtime FIM `Rule 554`) rồi khởi chạy trực tiếp **chính đường dẫn tệp đó trong `Downloads`**.
   - Mô hình 1 tệp này khớp trực tiếp với bản vá vừa cập nhật: `execute_phase1_fast_containment` gọi `!kill-process` trước `!quarantine-file` ([wazuh_tools.py](file:///home/oem/mini-soc-docker/agent/tools/wazuh_tools.py#L196-L220)) và `MoveFileWithLockRecovery` trong [quarantine-file.cs](file:///home/oem/mini-soc-docker/client-settings/victim-windows-10/active-response/quarantine-file.cs#L226-L257) tự giải phóng file handle đang khóa nếu cần.
3. [ ] **Khởi tạo & duy trì kết nối phiên về IP listener phụ trên Kali:**
   - Công cụ phải mở kết nối ra ngoài về `IP_phu:Port` đang lắng nghe trên Kali và **giữ tiến trình sống liên tục** (tối thiểu ~30–60 giây trở lên cho tới khi bị ngắt).
   - Khi `!kill-process` dừng tiến trình trên Windows hoặc `isolate-endpoint.exe` khóa Windows Firewall, phiên tương tác bên terminal Kali phụ sẽ bị cắt đứt ngay lập tức làm bằng chứng trực quan.

---

## 4. Checklist ràng buộc kỹ thuật của hệ thống SOC & chốt an toàn phòng lab

Người viết script cần kiểm tra từng điều kiện dưới đây để script không bị từ chối bởi Safety Gate, Tailer hoặc Endpoint Active Response:

- [ ] **Nguồn Threat Intel bên ngoài phải trả `VERDICT: MALICIOUS`:**
  - Chọn đúng phiên bản binary (`nc.exe` / `chisel` ...) đã có điểm độc hại trên **Hybrid Analysis v2** (Tầng 2) hoặc **VirusTotal v3** (Tầng 3).
  - Không chọn tệp trả `VERDICT: CLEAN` trên **CIRCL Hashlookup** (bị `GRD_CLEAN_TI_CONTAINMENT` chặn tại [safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L331-L343)) hoặc `404 Not Found` (`UNKNOWN`, Phase 1 sẽ không tự kích hoạt).
- [ ] **Thư mục FIM & phần mở rộng tệp hợp lệ:**
  - Tệp thực thi bắt buộc nằm trong `C:\Users\victim2\Downloads\` hoặc `C:\Users\victim2\Desktop\` ([ossec.conf](file:///home/oem/mini-soc-docker/client-settings/victim-windows-10/ossec.conf#L88)) và có đuôi thuộc `_EXECUTABLE_EXTENSIONS` (`.exe`, `.com`, `.scr`, `.bat`, `.cmd`, ... tại [wazuh_tools.py](file:///home/oem/mini-soc-docker/agent/tools/wazuh_tools.py#L29)).
  - Không đặt tệp trong các đường dẫn OS bảo vệ (`C:\Windows\`, `C:\Program Files\`, `C:\Program Files (x86)\`, `C:\ProgramData\Microsoft\`, `C:\Boot`, `C:\Recovery`, `C:\$Recycle.Bin`, `ossec-agent`) theo [safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L52-L57) và [quarantine-file.cs](file:///home/oem/mini-soc-docker/client-settings/victim-windows-10/active-response/quarantine-file.cs#L95-L104).
  - Đường dẫn và tên tệp không chứa `..` hoặc ký tự bị chặn bởi `_SHELL_INJECTION_RE` (`[\x00-\x1f\x7f;|&`$<>]` hoặc `$(`) tại [safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L59).
- [ ] **Tên tiến trình KHÔNG nằm trong danh sách bảo vệ:**
  - Basename của tệp (không tính `.exe`, ví dụ `nc`) **không được trùng** bất kỳ tên nào trong `ProtectedNames` của [kill-process.cs](file:///home/oem/mini-soc-docker/client-settings/victim-windows-10/active-response/kill-process.cs#L15-L47) và `ProtectedProcessNames` của [quarantine-file.cs](file:///home/oem/mini-soc-docker/client-settings/victim-windows-10/active-response/quarantine-file.cs#L17-L48) (ví dụ cấm đặt tên file là `cmd.exe`, `powershell.exe`, `explorer.exe`, `svchost.exe`, `ossec-agent.exe`, ...).
- [ ] **Đủ điều kiện đưa Phase 2 sang nhánh `keep_isolated`:**
  - Theo [tailers.py](file:///home/oem/mini-soc-docker/agent/watchers/tailers.py#L368-L372), event Sysmon không phải FIM cần đạt `level >= 6` để mở AI loop.
  - Theo [controller.py](file:///home/oem/mini-soc-docker/agent/core/controller.py#L420-L452), để Phase 2 khóa cứng **`keep_isolated`** (thay vì `release_isolation`), luồng điều tra phải có bằng chứng thực thi tiến trình (`process_name` / `process_id` / Sysmon / PowerShell / `T1059`), không chỉ là một alert FIM tĩnh đơn lẻ.
- [ ] **Tránh đụng bộ lọc FIM Cooldown & Rate-limit khi test nhiều lần:**
  - [tailers.py](file:///home/oem/mini-soc-docker/agent/watchers/tailers.py#L22) và [L426-L438](file:///home/oem/mini-soc-docker/agent/watchers/tailers.py#L426-L438) bỏ qua FIM alert trùng cặp `(agent, file_path, hash)` trong `60` giây; cần chờ >60s hoặc reset giữa hai lần test.
  - [safety_gate.py](file:///home/oem/mini-soc-docker/agent/core/safety_gate.py#L96-L102) giới hạn tối đa `5` lần endpoint containment tự động trong `300` giây (`GRD_BLAST_RADIUS_RATE_LIMIT`); tránh bấm chạy test liên hoàn quá 5 lần trong 5 phút.
- [ ] **Chốt an toàn mạng & VM trong chính mã script:**
  - Validate đầu vào IP listener phụ: từ chối chạy ngay nếu IP đích không thuộc dải Private RFC1918 (`192.168.*`, `10.*`, `172.16-31.*`) hoặc trùng với các IP hạ tầng trong `DEFAULT_PROTECTED_IPS` ([firewall_tools.py](file:///home/oem/mini-soc-docker/agent/tools/firewall_tools.py#L15-L28)).
  - IP listener phụ trên Kali bắt buộc phải **khác IP Kali chính** đã dùng ở Màn 1 (để không bị pfSense drop ngay trước khi kết nối kịp thiết lập).
  - Yêu cầu vận hành trước khi chạy script: VM đã biên dịch bản AR mới nhất bằng `build-and-install.ps1`, đã thêm loại trừ Windows Defender cho thư mục staging / `Downloads` / `quarantine`, đã tắt Shared Folders/Clipboard host↔VM và đã chụp Snapshot sạch.

---

## 5. Checklist nghiệm thu khi chạy thử script Màn 3 (Definition of Done)

- [ ] Trên Kali phụ nhận được phiên kết nối sống từ Victim Windows 10 ngay sau khi chạy `Run`.
- [ ] Web GUI mở **`CASE-0003` (ENDPOINT)** cho Agent `003`, Live Stream ghi nhận `tool_decode_base64` giải mã sạch lệnh PowerShell UTF-16LE không còn ký tự null.
- [ ] Threat Intel trả về `VERDICT: MALICIOUS` trực tiếp từ **Hybrid Analysis v2** hoặc **VirusTotal** (hoàn toàn không nạp tay vào MISP Vault).
- [ ] AI kết luận `TRUE POSITIVE` kèm tag MITRE (`T1059.001` ...).
- [ ] Phản ứng Endpoint chạy đủ 3 bước: `!kill-process` dừng tiến trình (phiên trên Kali phụ **đứt kết nối ngay lập tức**), `!quarantine-file` di chuyển tệp khỏi `C:\Users\victim2\Downloads\` sang `C:\Program Files (x86)\ossec-agent\quarantine\` (kèm `.meta.json` và khóa ACL `icacls`), và Phase 2 khóa trạng thái **`ISOLATED (LOCKED)`**.
- [ ] Trên Windows 10 chạy `ping 192.168.45.1` và `ping 8.8.8.8` báo lỗi mất mạng hoàn toàn.
- [ ] Agent `003` vẫn giữ liên lạc quản trị `:1514` với Wazuh Manager để sang Màn 4 bấm Human Confirmation Gate mở cô lập thành công.
