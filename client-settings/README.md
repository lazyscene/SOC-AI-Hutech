# Client Settings & Wazuh Active Response Scripts

Thư mục này lưu cấu hình Wazuh Agent và bộ Active Response cho cả hai máy nạn nhân, phân chia theo phần dùng chung và phần riêng từng hệ điều hành:

- `test_active_response.py` *(dùng chung ở thư mục mẹ)*: Script CLI gọi Wazuh Manager REST API (`:55000/active-response`) để kiểm thử Live Active Response trên Agent `002` (Linux), Agent `003` (Windows) hoặc cả hai (`--agent all`). Đọc thông tin đăng nhập từ biến môi trường / `.env`, không hardcode mật khẩu.
- `victim-linux-server/` *(Agent `002` - Ubuntu Server)*:
  - `ossec.conf`: Bản snapshot cấu hình Wazuh Agent trên `victim-linux-server` (FIM realtime + localfiles + active-response enabled).
  - `active-response/`: 5 script Python (`quarantine-file`, `restore-file`, `kill-process`, `isolate-endpoint`, `unisolate-endpoint`).
  - `install.sh`: Cài đặt toàn bộ script vào `/var/ossec/active-response/bin/` với quyền `root:wazuh` (`0750`).
- `victim-windows-10/` *(Agent `003` - Windows 10)*:
  - `ossec.conf`: Bản snapshot cấu hình Wazuh Agent trên `victim-windows-10` (FIM realtime `C:\Users\*\Downloads`, `C:\Users\*\Desktop` + Sysmon + active-response enabled).
  - `active-response/`: 5 mã nguồn C# (`.cs`) tương ứng (`quarantine-file.cs`, `restore-file.cs`, `kill-process.cs`, `isolate-endpoint.cs`, `unisolate-endpoint.cs`).
  - `build-and-install.ps1`: Biên dịch trực tiếp 5 tệp `.cs` bằng `csc.exe` (.NET Framework 4.x có sẵn trên Windows) thành `.exe` trong `C:\Program Files (x86)\ossec-agent\active-response\bin\`.

## Cách sử dụng `test_active_response.py`

```bash
# Kiểm tra trạng thái Agent 002 & 003
python3 client-settings/test_active_response.py --check-agents

# Test cách ly -> khôi phục file trên Linux (Agent 002)
python3 client-settings/test_active_response.py --agent 002 \
  --quarantine-file /tmp/test_sample.txt --restore-file /tmp/test_sample.txt

# Test đầy đủ trên Windows (Agent 003)
python3 client-settings/test_active_response.py --agent 003 \
  --quarantine-file 'C:\Users\victim2\Downloads\test_sample.txt' \
  --restore-file 'C:\Users\victim2\Downloads\test_sample.txt' \
  --include-isolation
```
