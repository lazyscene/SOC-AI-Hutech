# Tài liệu Bàn giao Dự án Mini SOC Docker (`scene`)

Tài liệu này giúp thành viên mới tiếp nhận VM và chạy lại toàn bộ hệ thống (bất kể dùng tài khoản Gemini/Antigravity nào).

## 1. Tổng quan nhanh
- **Repo:** `/home/oem/mini-soc-docker` (nhánh đang phát triển: `scene`).
- **Tài liệu quy tắc tự động cho AI:** [.agents/rules/soc-workflow.md](.agents/rules/soc-workflow.md) và [.agents/skills/PROJECT_CONTEXT.md](.agents/skills/PROJECT_CONTEXT.md) *(được Antigravity tự nạp ở mỗi chat mới)*.
- **Lịch sử thay đổi gần nhất:** [change.md](change.md).

## 2. Thành phần hệ thống & Trạng thái bàn giao
| Thành phần | Địa chỉ / Container | Ghi chú |
|---|---|---|
| Wazuh SIEM 4.9 (Headless) | `soc-siem` (`192.168.171.34`) | Cổng `1514`, `1515`, `514/udp`, `55000` |
| SOC AI Agent + Web GUI | `soc-ai-agent` (`:8080`) | Đọc `/var/ossec/logs/alerts/alerts.json` |
| pfSense Firewall Gateway | `192.168.171.2` | REST API v2 (`/api/v2/firewall/aliases`), gửi syslog về `:514/udp` |
| Host GPU Ollama (`qwen3.5:4b`) | `192.168.63.1:11434` | Qua interface `ens33` (`192.168.63.138`) |
| Victim Linux Server (Agent `002`) | `192.168.214.10` | SSH user `server`, 5 script AR Python đã cài tại `/var/ossec/active-response/bin/` |
| Victim Windows 10 (Agent `003`) | `192.168.45.17` | SSH user `victim2` (Admin), 5 binary AR `.exe` đã biên dịch tại `C:\Program Files (x86)\ossec-agent\active-response\bin\` |

> **Thông tin mật khẩu / API Key:** Không lưu trong Git. Xem file `.env` cục bộ trên VM (cho `WAZUH_API_*`, `PFSENSE_API_KEY`, `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`) và nhận mật khẩu SSH các máy victim qua kênh bàn giao riêng.

## 3. Các lệnh vận hành thường dùng

### Khởi động / kiểm tra dịch vụ
```bash
# Kiểm tra container
sudo docker ps -a

# Bật / rebuild lại soc-ai-agent (Web GUI tại http://192.168.171.34:8080 hoặc http://127.0.0.1:8080)
sudo docker compose up -d --build soc-ai-agent

# Kiểm tra các Wazuh Agent đang kết nối
sudo docker exec soc-siem /var/ossec/bin/agent_control -l
```

### Chạy kiểm thử tự động (sau khi sửa code)
```bash
# Bộ unit test Python (hiện 42/42 OK)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v

# Kiểm tra cú pháp JS Web GUI
node --check agent/web/static/js/modules/rooms.js agent/web/static/js/modules/assets.js
```

### Kiểm thử Live Active Response trên 2 máy Victim
Xem hướng dẫn chi tiết trong [client-settings/README.md](client-settings/README.md):
```bash
# Kiểm tra trạng thái Agent 002 & 003 qua Wazuh API (:55000)
python3 client-settings/test_active_response.py --check-agents

# Test cách ly -> khôi phục file trên Linux (002)
python3 client-settings/test_active_response.py --agent 002 \
  --quarantine-file /tmp/test_sample.txt --restore-file /tmp/test_sample.txt
```

## 4. Lưu ý vận hành quan trọng khi tiếp nhận
1. **Route mạng trên SOC VM:** Đảm bảo `default` route và các route `192.168.45.0/24`, `192.168.214.0/24` đi qua gateway `192.168.171.2` trên `ens37` (kiểm tra nhanh bằng `ip route show`).
2. **File cục bộ chưa đưa lên Git:** `benchmark/data/alerts.json` và `benchmark/scenario/` là dữ liệu thử nghiệm cục bộ của tác giả trước, không cần commit lên Git nếu không dùng.
3. **Nếu cần đối chiếu lại cuộc hội thoại cũ trên VM:** Log transcript thô nằm tại `/home/oem/.gemini/antigravity/brain/800ae7fa-aff1-4c8b-ace2-3e8dd0792510/.system_generated/logs/transcript.jsonl` (chỉ có trên máy VM user `oem`, không gắn với tài khoản Gemini mới).
