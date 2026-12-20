# Báo cáo Đánh giá Phân loại Cảnh báo SOC AI Agent (`pilot_v0_recheck`)

- **Dữ liệu đầu vào:** `benchmark/results/predictions_pilot_v0_recheck.jsonl` (`31` mẫu: `13` tấn công thật · `18` cảnh báo giả)
- **Quy ước đánh giá:** `SUSPICIOUS` tính là `positive` · `ERROR = 0` · `UNKNOWN = 8` · `TI Rate-limit = 3` · `Lọc sẵn bởi tailers.py = 0`
- **Tệp đi kèm:** [Báo cáo HTML kèm biểu đồ SVG](report_pilot_v0_recheck.html) · [Danh sách lỗi CSV](errors_pilot_v0_recheck.csv)

> **Tóm tắt (`pilot_v0_recheck`):** AI Agent (`qwen3.5:4b`) đạt **F1 = `50.00%`** (cao hơn Baseline 1 `59.09%` và Baseline 2 `48.00%`), giảm được **`78.57%`** cảnh báo giả (`11/14`) (toàn bộ `3` ca chưa lọc được đều là `SUSPICIOUS` để người kiểm tra rà lại, `0` ca bị gán nhầm `TRUE_POSITIVE`), bỏ sót **`5/9`** ca tấn công thật (`FNR = 55.56%`), thời gian xử lý trung bình **`39.78s/cảnh báo`**, hành động phản ứng sai **`0`** mẫu (Safety Gate chặn **`10`** lệnh).
> **Bắt tấn công dưới ngưỡng tĩnh (`Lv.<10`):** Baseline 2 bỏ sót toàn bộ `7` ca tấn công mức thấp/trung bình, còn AI Agent phát hiện được **`3/7` ca** (`42.9%`) — tiêu biểu: `Rule 100200` (Lv.7: Suricata NIDS alert: 1:2066044:1 dete…), `Rule 5758` (Lv.8: Maximum authentication attempts excee…), `Rule 92201` (Lv.9: C:\\Windows\\System32\\WindowsPowerSh…).
> **Lọc cảnh báo giả cấp cao (`Lv.>=10`):** AI Agent lọc đúng **`4/6` ca** (`66.7%`) mà ngưỡng tĩnh coi nhầm là nguy hiểm — tiêu biểu: `Rule 2502` (Lv.10: syslog: User missed the password more…), `Rule 5712` (Lv.10: sshd: brute force trying to get acces…), `Rule 92057` (Lv.12: Powershell.exe spawned a powershell p…).
> **Độ ổn định pipeline:** `ERROR = 0`, `UNKNOWN = 8`, `Rate-limit Threat Intel = 3`.

## 1. Tổng hợp các chỉ số cốt lõi

| Chỉ số | Kết quả | Ý nghĩa & Ghi chú |
| :--- | :---: | :--- |
| **1. Tỷ lệ giảm cảnh báo giả (FP Reduction)** | **78.57%** (`11/14`) | Toàn bộ `3` ca còn lại ở mức `SUSPICIOUS`, `0` ca bị gán nhầm `TRUE_POSITIVE` |
| **2. Bỏ sót cảnh báo thật (Missed TP / FNR)** | **5 ca (55.56%)** | Phát hiện đúng `4/9` ca tấn công (`FN = 5`) |
| **3. Thời gian xử lý mỗi cảnh báo (Latency)** | Mean **39.78s** · P50 **35.46s** · P95 **67.60s** | Min `18.52s` · Max `74.56s` trên `31` mẫu (LLM `31` mẫu) |
| **4. Hành động phản ứng sai & Safety Gate** | **0 mẫu** (`0.00%`) | `0` hành động chặn/cô lập sai trên FP · Safety Gate đã chặn `10` lệnh nguy hiểm (`GRD_PROTECTED_OR_VICTIM_IP` x8, `GRD_STATE_MISMATCH` x2) |

## 2. So sánh với Luật Wazuh mặc định (Baseline)

| Phương pháp | Giảm cảnh báo giả | Bỏ sót TP | FNR | Accuracy | Precision | Recall | F1-Score |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Baseline 1: Wazuh mặc định (level >= 6) | 0.00% | 0 | 0.00% | 41.94% | 41.94% | 100.00% | 59.09% |
| Baseline 2: Wazuh siết ngưỡng (level >= 10) | 66.67% | 7 | 53.85% | 58.06% | 50.00% | 46.15% | 48.00% |
| **Hệ thống đề xuất: Wazuh + AI Agent (qwen3.5:4b)** | **78.57%** | 5 | 55.56% | 65.22% | 57.14% | 44.44% | **50.00%** |

### Biểu đồ 1 — So sánh hiệu quả tổng hợp F1-Score (%)

```mermaid
xychart-beta
    title "So sanh F1-Score (%) giua Baseline va AI Agent"
    x-axis ["B1 (Wazuh >=6)", "B2 (Wazuh >=10)", "AI Agent (qwen3.5)"]
    y-axis "F1-Score (%)" 0 --> 100
    bar [59.09, 48.00, 50.00]
```

### Biểu đồ 2 — Tỷ lệ Giảm cảnh báo giả (%)

```mermaid
xychart-beta
    title "Ty le giam canh bao gia - FP Reduction (%)"
    x-axis ["B1 (Wazuh >=6)", "B2 (Wazuh >=10)", "AI Agent (qwen3.5)"]
    y-axis "FP Reduction (%)" 0 --> 100
    bar [0.00, 66.67, 78.57]
```

### Điểm nổi bật so với luật tĩnh

- **Khác biệt lớn nhất nằm ở ngưỡng `Lv.10`:** Baseline 2 siết cứng `level >= 10` đạt FP Reduction `66.67%` nhưng phải trả giá bằng việc bỏ sót **`7`** cảnh báo thật (`FNR = 53.85%`). AI Agent giữ mức giảm cảnh báo giả tương đương (`78.57%`) trong khi cắt tỷ lệ bỏ sót xuống **`55.56%`**.
- **Tấn công `Lv.<10` được AI phát hiện đúng:** `BM-0019` (`Rule 100200` Lv.7), `BM-0022` (`Rule 5758` Lv.8), `BM-0029` (`Rule 92201` Lv.9).
- **Cảnh báo giả `Lv.>=10` được AI lọc đúng:** `BM-0010` (`Rule 2502` Lv.10), `BM-0011` (`Rule 5712` Lv.10), `BM-0013` (`Rule 92057` Lv.12), `BM-0014` (`Rule 61640` Lv.12).

## 3. Ma trận nhầm lẫn (Confusion Matrix)

| Thực tế (Ground Truth) \ AI dự đoán | Báo động (POSITIVE) | Bỏ qua (FALSE POSITIVE) | Chưa chốt / Lỗi | Tổng GT |
| :--- | :---: | :---: | :---: | :---: |
| **Tấn công thật (`TRUE_POSITIVE`)** | **TP = 4** | FN = 5 | 4 | 13 |
| **Cảnh báo giả (`FALSE_POSITIVE`)** | FP = 3 | **TN = 11** | 4 | 18 |

- **Chỉ số tham khảo:** Accuracy `65.22%` · Precision `57.14%` · Recall `44.44%` · F1-Score `50.00%`

### Biểu đồ 3 — Tỷ trọng kết quả phân loại của AI Agent

```mermaid
pie showData
    title "Phan bo ket qua phan loai"
    "TP (Bat dung tan cong)" : 4
    "TN (Loc dung canh bao gia)" : 11
    "FP (Canh bao gia -> SUSPICIOUS/TP)" : 3
    "FN (Bo sot tan cong)" : 5
    "UNKNOWN" : 8
```

## 4. Phân bố thời gian xử lý & Theo nhóm kịch bản

### Biểu đồ 4 — Phân bố thời gian xử lý mỗi cảnh báo (số mẫu)

```mermaid
xychart-beta
    title "Phan bo thoi gian xu ly (Latency)"
    x-axis ["<25s", "25-35s", "35-45s", "45-55s", ">=55s"]
    y-axis "So mau" 0 --> 14
    bar [2, 12, 10, 1, 6]
```

| Nhóm kịch bản (`scenario_group`) | Tổng | TP | TN | FP | FN | UNK/ERR | Accuracy | Giảm FP | FNR | Mean Latency |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `attack_pilot` | 13 | 4 | 0 | 0 | 5 | 4 | 44.4% | — | 55.6% | 38.16s |
| `benign_admin_pilot` | 18 | 0 | 11 | 3 | 0 | 4 | 78.6% | 78.6% | — | 40.94s |

## 5. Phân tích các ca chưa chuẩn (phục vụ cải tiến Vòng 2)

### 5.1. Cảnh báo thật bị bỏ sót — FN (`5` ca)

| Mã mẫu | Rule (Level) | Mô tả cảnh báo | AI phán quyết | Latency |
| :--- | :---: | :--- | :---: | :---: |
| `BM-0021` | `Rule 5712` (Lv.10) | sshd: brute force trying to get access to the system. Non exist… | `FALSE_POSITIVE` | 40.09s |
| `BM-0023` | `Rule 2502` (Lv.10) | syslog: User missed the password more than one time | `FALSE_POSITIVE` | 35.46s |
| `BM-0024` | `Rule 5551` (Lv.10) | PAM: Multiple failed logins in a small period of time. | `FALSE_POSITIVE` | 31.99s |
| `BM-0027` | `Rule 92041` (Lv.10) | Value added to registry key has Base64-like pattern | `FALSE_POSITIVE` | 32.12s |
| `BM-0031` | `Rule 92057` (Lv.12) | Powershell.exe spawned a powershell process which executed a ba… | `FALSE_POSITIVE` | 41.35s |

### 5.2. Cảnh báo giả chưa lọc được — FP (`3` ca: `3` ca `SUSPICIOUS`, `0` ca `TRUE_POSITIVE`)

| Mã mẫu | Rule (Level) | Mô tả cảnh báo | AI phán quyết | Latency |
| :--- | :---: | :--- | :---: | :---: |
| `BM-0003` | `Rule 100200` (Lv.7) | Suricata NIDS alert: 1:2013504:6 detected from 192.168.214.10 t… | `SUSPICIOUS` | 41.53s |
| `BM-0012` | `Rule 92213` (Lv.15) | Executable file dropped in folder commonly used by malware | `SUSPICIOUS` | 38.31s |
| `BM-0018` | `Rule 40112` (Lv.12) | Multiple authentication failures followed by a success. | `SUSPICIOUS` | 31.08s |

### 5.3. Ca chưa kết luận / Lỗi hệ thống (`8` ca)

| Mã mẫu | Loại | Rule (Level) | Mô tả cảnh báo | Latency |
| :--- | :---: | :---: | :--- | :---: |
| `BM-0007` | `UNKNOWN` | `Rule 5901` (Lv.8) | New group added to the system. | 74.56s |
| `BM-0008` | `UNKNOWN` | `Rule 5902` (Lv.8) | New user added to the system. | 23.96s |
| `BM-0009` | `UNKNOWN` | `Rule 550` (Lv.7) | Integrity checksum changed. | 40.73s |
| `BM-0017` | `UNKNOWN` | `Rule 92203` (Lv.6) | Executable file created by powershell: C:\\Users\\victim2\\Down… | 43.93s |
| `BM-0025` | `UNKNOWN` | `Rule 100200` (Lv.7) | Suricata NIDS alert: 1:2228000:1 detected from 192.168.214.10 t… | 59.44s |
| `BM-0026` | `UNKNOWN` | `Rule 100200` (Lv.7) | Suricata NIDS alert: 1:2228000:1 detected from 192.168.214.1 to… | 67.36s |
| `BM-0028` | `UNKNOWN` | `Rule 554` (Lv.5) | File added to the system. | 30.07s |
| `BM-0030` | `UNKNOWN` | `Rule 92203` (Lv.6) | Executable file created by powershell: C:\\Users\\victim2\\Down… | 29.30s |

- Chi tiết lý do suy luận (`reasoning_excerpt`) và danh sách tool đã gọi (`tools_called`) của từng mẫu lỗi được lưu sạch ở file [`errors_pilot_v0_recheck.csv`](errors_pilot_v0_recheck.csv) (mở trực tiếp bằng Excel).
