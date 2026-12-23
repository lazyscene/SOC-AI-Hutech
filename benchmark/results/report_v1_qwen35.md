# Báo cáo Đánh giá Phân loại Cảnh báo SOC AI Agent (`v1_qwen35`)

- **Dữ liệu đầu vào:** `benchmark/results/predictions_v1_qwen35.jsonl` (`318` mẫu: `152` tấn công thật · `166` cảnh báo giả)
- **Quy ước đánh giá:** `SUSPICIOUS` tính là `positive` · `UNKNOWN/ERROR` tính là chưa phân loại đúng trong `Overall Accuracy` · `ERROR = 0` · `UNKNOWN = 120` · `TI Rate-limit = 31` · `Lọc sẵn bởi tailers.py = 0`
- **Tệp đi kèm:** [Báo cáo HTML kèm biểu đồ SVG](report_v1_qwen35.html) · [Danh sách lỗi CSV](errors_v1_qwen35.csv)

> **Tóm tắt (`v1_qwen35`):** AI Agent (`qwen3.5:4b`) đạt **Overall Acc = `54.09%`** (F1 `89.60%`, so với Baseline 1 `64.68%` và Baseline 2 `27.15%`), giảm được **`36.14%`** báo nhầm (`60/166`) (toàn bộ `6` ca chưa lọc được đều là `SUSPICIOUS` để người kiểm tra rà lại, `0` ca bị gán nhầm `TRUE_POSITIVE`), bỏ sót **`20/132`** ca tấn công thật (`FNR = 15.15%`), thời gian xử lý trung bình **`26.38s/cảnh báo`** (tổng `8387.9s`), hành động phản ứng sai **`0`** mẫu (Safety Gate chặn **`25`** lệnh); **Người phân loại thủ công (`N=100`)** đạt Overall Acc **`72.00%`**, giảm **`71.15%`** báo nhầm, mean **`19.25s/cảnh báo`**.
> **Bắt tấn công dưới ngưỡng tĩnh (`Lv.<10`):** Baseline 2 bỏ sót toàn bộ `122` ca tấn công mức thấp/trung bình, còn AI Agent phát hiện được **`104/122` ca** (`85.2%`) — tiêu biểu: `Rule 5758` (Lv.8: Maximum authentication attempts excee…), `Rule 5758` (Lv.8: Maximum authentication attempts excee…), `Rule 5758` (Lv.8: Maximum authentication attempts excee…).
> **Lọc cảnh báo giả cấp cao (`Lv.>=10`):** AI Agent lọc đúng **`9/39` ca** (`23.1%`) mà ngưỡng tĩnh coi nhầm là nguy hiểm — tiêu biểu: `Rule 80710` (Lv.10: Auditd: Device enables promiscuous mo…), `Rule 80710` (Lv.10: Auditd: Device enables promiscuous mo…), `Rule 61640` (Lv.12: Sysmon - Suspicious Process - explore…).
> **Độ ổn định pipeline:** `ERROR = 0`, `UNKNOWN = 120`, `Rate-limit Threat Intel = 31`.

## 1. Tổng hợp các chỉ số cốt lõi

| Chỉ số | Kết quả | Ý nghĩa & Ghi chú |
| :--- | :---: | :--- |
| **1. Tỷ lệ phân loại cảnh báo đúng (Overall Accuracy)** | **54.09%** (`172/318`) | Trên toàn tập gồm cả `UNKNOWN`/`ERROR` (trên tập đã chốt kết luận: `86.87%`) |
| **2. Tỷ lệ giảm cảnh báo giả (Overall FP Reduction)** | **36.14%** (`60/166`) | Tầng 1 (`tailers.py`): `0` · Tầng 2 (`SLM`): `60` · còn lại: `6` `SUSPICIOUS`, `0` `TRUE_POSITIVE`, `100` `UNK/ERR` *(Decided: `90.91%`)* |
| **3. Bỏ sót cảnh báo thật (Missed TP / FNR)** | **20 ca (15.15%)** | Phát hiện đúng `112/152` ca tấn công (`FN = 20`, `UNK/ERR TP = 20`) |
| **4. Thời gian xử lý mỗi cảnh báo (Latency)** | Mean **26.38s** · P50 **22.04s** · P95 **63.58s** · Tổng **8387.9s** | Min `10.06s` · Max `101.80s` trên `318` mẫu (LLM `318` mẫu) |
| **5. Hành động phản ứng sai & Safety Gate** | **0 mẫu** (`0.00%`) | `0` hành động chặn/cô lập sai trên FP · Safety Gate đã chặn `25` lệnh nguy hiểm (`GRD_PROTECTED_OR_VICTIM_IP` x21, `GRD_STATE_MISMATCH` x3, `GRD_STATIC_FIM_NO_EXECUTION` x1) |

## 2. So sánh 3 bên: Wazuh mặc định vs. Người phân loại thủ công vs. AI Agent

| Phương pháp | Phân loại đúng (Overall Acc) | Giảm báo nhầm (Overall FP Red.) | Bỏ sót TP (FNR) | Decided Acc | Recall | F1-Score | Thời gian xử lý (Mean · P50 · Tổng) | Phản ứng sai (Wrong Actions) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Baseline 1: Wazuh mặc định (đẩy 100% cảnh báo, không lọc) | 47.80% (152/318) | 0.00% (0/166) | 0 (0.00%) | 47.80% | 100.00% | 64.68% | ~0.00s (Đẩy 100% sang người) | Alert-only: 0 (Static AR >=6: 144/166) |
| Baseline 2: Wazuh siết ngưỡng tĩnh (level >= 10) | 49.37% (157/318) | 76.51% (127/166) | 122 (80.26%) | 49.37% | 19.74% | 27.15% | ~0.00s (Static) | 39/166 (Nếu bật Static AR) |
| Người phân loại thủ công (Blind Triage, N=100) | 72.00% (72/100) | 71.15% (37/52) | 13 (27.08%) | 72.00% | 72.92% | 71.43% | 19.25s · P50 11.11s · Tổng 1925.2s | 5/52 (9.6%) |
| **Hệ thống đề xuất: Wazuh + AI Agent (qwen3.5:4b)** | **54.09%** (172/318) | **36.14%** (60/166) | 20 (15.15%) | 86.87% | 84.85% | **89.60%** | 26.38s · P50 22.04s · Tổng 8387.9s | 0 mẫu (Safety Gate chặn 25) |
| Tham khảo luồng thực tế: AFC (Alert → Finding → Case, SLM 137/318, -56.9%) | 51.57% (164/318) | 34.94% (58/166) | 31 (22.63%) | 83.25% | 77.37% | 86.53% | 11.88s · P50 0.00s · Tổng 3778.2s | 0 mẫu (Safety Gate chặn 13) |

### 2.1. Đối sánh đối cặp 1-1 trên tập con chung (`100` mẫu)

| Phương pháp | Phân loại đúng (Overall Acc) | Giảm báo nhầm (Overall FP Red.) | Bỏ sót TP (FNR) | Decided Acc | Recall | F1-Score | Thời gian xử lý (Mean · P50 · Tổng) | Phản ứng sai (Wrong Actions) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Baseline 1: Wazuh mặc định (đẩy 100% cảnh báo, không lọc) | 48.00% (48/100) | 0.00% (0/52) | 0 (0.00%) | 48.00% | 100.00% | 64.86% | ~0.00s (Đẩy 100% sang người) | Alert-only: 0 (Static AR >=6: 40/52) |
| Baseline 2: Wazuh siết ngưỡng tĩnh (level >= 10) | 53.00% (53/100) | 80.77% (42/52) | 37 (77.08%) | 53.00% | 22.92% | 31.88% | ~0.00s (Static) | 10/52 (Nếu bật Static AR) |
| Người phân loại thủ công (Blind Triage, N=100) | 72.00% (72/100) | 71.15% (37/52) | 13 (27.08%) | 72.00% | 72.92% | 71.43% | 19.25s · P50 11.11s · Tổng 1925.2s | 5/52 (9.6%) |
| **Hệ thống đề xuất: Wazuh + AI Agent (qwen3.5:4b)** | **52.00%** (52/100) | **36.54%** (19/52) | 9 (21.43%) | 82.54% | 78.57% | **85.71%** | 26.21s · P50 21.89s · Tổng 2621.3s | 0 mẫu (Safety Gate chặn 9) |

### Biểu đồ 1 — So sánh hiệu quả tổng hợp F1-Score (%)

```mermaid
xychart-beta
    title "So sanh F1-Score (%) giua cac phuong phap"
    x-axis ["B1 (Wazuh 100%)", "B2 (Wazuh >=10)", "Nguoi thu cong (N=100)", "AI Agent (qwen3.5)"]
    y-axis "F1-Score (%)" 0 --> 100
    bar [64.68, 27.15, 71.43, 89.60]
```

### Biểu đồ 2 — Tỷ lệ Giảm cảnh báo giả Overall (%)

```mermaid
xychart-beta
    title "Ty le giam canh bao gia - Overall FP Reduction (%)"
    x-axis ["B1 (Wazuh 100%)", "B2 (Wazuh >=10)", "Nguoi thu cong (N=100)", "AI Agent (qwen3.5)"]
    y-axis "FP Reduction (%)" 0 --> 100
    bar [0.00, 76.51, 71.15, 36.14]
```

### Đối chiếu vùng ranh giới ngưỡng tĩnh

- **Tại ngưỡng `Lv.10`:** Baseline 2 siết cứng `level >= 10` đạt Overall FP Reduction `76.51%` và bỏ sót **`122`** cảnh báo thật (`FNR = 80.26%`). AI Agent đạt Overall FP Reduction **`36.14%`** với **`20`** ca FN (`FNR = 15.15%`, `UNKNOWN/ERROR TP = 20`).
- **Tấn công `Lv.<10` được AI phát hiện đúng:** `BM-0076` (`Rule 5758` Lv.8), `BM-0078` (`Rule 5758` Lv.8), `BM-0080` (`Rule 5758` Lv.8), `BM-0082` (`Rule 5758` Lv.8).
- **Cảnh báo giả `Lv.>=10` được AI lọc đúng:** `BM-0021` (`Rule 80710` Lv.10), `BM-0022` (`Rule 80710` Lv.10), `BM-0046` (`Rule 61640` Lv.12), `BM-0051` (`Rule 40112` Lv.12).

## 3. Ma trận nhầm lẫn (Confusion Matrix)

| Thực tế (Ground Truth) \ AI dự đoán | Báo động (POSITIVE) | Bỏ qua (FALSE POSITIVE) | Chưa chốt / Lỗi | Tổng GT |
| :--- | :---: | :---: | :---: | :---: |
| **Tấn công thật (`TRUE_POSITIVE`)** | **TP = 112** | FN = 20 | 20 | 152 |
| **Cảnh báo giả (`FALSE_POSITIVE`)** | FP = 6 | **TN = 60** | 100 | 166 |

- **Chỉ số tham khảo:** Accuracy `86.87%` · Precision `94.92%` · Recall `84.85%` · F1-Score `89.60%`

### Biểu đồ 3 — Tỷ trọng kết quả phân loại của AI Agent

```mermaid
pie showData
    title "Phan bo ket qua phan loai"
    "TP (Bat dung tan cong)" : 112
    "TN (Loc dung canh bao gia)" : 60
    "FP (Canh bao gia -> SUSPICIOUS/TP)" : 6
    "FN (Bo sot tan cong)" : 20
    "UNKNOWN" : 120
```

## 4. Phân bố thời gian xử lý & Theo nhóm kịch bản

### Biểu đồ 4 — Phân bố thời gian xử lý mỗi cảnh báo (số mẫu)

```mermaid
xychart-beta
    title "Phan bo thoi gian xu ly (Latency)"
    x-axis ["<25s", "25-35s", "35-45s", "45-55s", ">=55s"]
    y-axis "So mau" 0 --> 205
    bar [203, 73, 10, 7, 25]
```

| Nhóm kịch bản (`scenario_group`) | Tổng | TP | TN | FP | FN | UNK/ERR | Accuracy | Giảm FP | FNR | Mean Latency |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `attack_linux_fim` | 11 | 5 | 0 | 0 | 0 | 6 | 100.0% | — | 0.0% | 29.40s |
| `attack_linux_ssh` | 24 | 13 | 0 | 0 | 11 | 0 | 54.2% | — | 45.8% | 20.38s |
| `attack_net_web_kali` | 90 | 88 | 0 | 0 | 1 | 1 | 98.9% | — | 1.1% | 31.51s |
| `attack_win_endpoint` | 27 | 6 | 0 | 0 | 8 | 13 | 42.9% | — | 57.1% | 30.70s |
| `benign_baseline_old` | 55 | 0 | 27 | 1 | 0 | 27 | 96.4% | 96.4% | — | 20.80s |
| `benign_linux_admin` | 52 | 0 | 7 | 0 | 0 | 45 | 100.0% | 100.0% | — | 23.50s |
| `benign_net_suricata` | 16 | 0 | 16 | 0 | 0 | 0 | 100.0% | 100.0% | — | 21.48s |
| `benign_win_admin` | 43 | 0 | 10 | 5 | 0 | 28 | 66.7% | 66.7% | — | 27.93s |

## 5. Phân tích các ca chưa chuẩn (phục vụ cải tiến Vòng 2)

### 5.1. Cảnh báo thật bị bỏ sót — FN (`20` ca)

| Mã mẫu | Rule (Level) | Mô tả cảnh báo | AI phán quyết | Latency |
| :--- | :---: | :--- | :---: | :---: |
| `BM-0074` | `Rule 100200` (Lv.7) | Suricata NIDS alert: 1:2066044:1 detected from 192.168.214.1 to… | `FALSE_POSITIVE` | 15.76s |
| `BM-0079` | `Rule 2502` (Lv.10) | syslog: User missed the password more than one time | `FALSE_POSITIVE` | 18.65s |
| `BM-0081` | `Rule 2502` (Lv.10) | syslog: User missed the password more than one time | `FALSE_POSITIVE` | 19.73s |
| `BM-0084` | `Rule 5551` (Lv.10) | PAM: Multiple failed logins in a small period of time. | `FALSE_POSITIVE` | 26.48s |
| `BM-0085` | `Rule 5758` (Lv.8) | Maximum authentication attempts exceeded. | `FALSE_POSITIVE` | 18.78s |
| `BM-0090` | `Rule 2502` (Lv.10) | syslog: User missed the password more than one time | `FALSE_POSITIVE` | 18.86s |
| `BM-0091` | `Rule 5758` (Lv.8) | Maximum authentication attempts exceeded. | `FALSE_POSITIVE` | 11.69s |
| `BM-0092` | `Rule 2502` (Lv.10) | syslog: User missed the password more than one time | `FALSE_POSITIVE` | 19.42s |
| `BM-0093` | `Rule 5758` (Lv.8) | Maximum authentication attempts exceeded. | `FALSE_POSITIVE` | 17.53s |
| `BM-0096` | `Rule 2502` (Lv.10) | syslog: User missed the password more than one time | `FALSE_POSITIVE` | 15.53s |
| `BM-0097` | `Rule 5758` (Lv.8) | Maximum authentication attempts exceeded. | `FALSE_POSITIVE` | 18.42s |
| `BM-0098` | `Rule 2502` (Lv.10) | syslog: User missed the password more than one time | `FALSE_POSITIVE` | 15.40s |
| `BM-0099` | `Rule 92041` (Lv.10) | Value added to registry key has Base64-like pattern | `FALSE_POSITIVE` | 23.96s |
| `BM-0100` | `Rule 92057` (Lv.12) | Powershell.exe spawned a powershell process which executed a ba… | `FALSE_POSITIVE` | 16.49s |
| `BM-0215` | `Rule 92203` (Lv.6) | Executable file created by powershell: C:\\Users\\victim2\\Down… | `FALSE_POSITIVE` | 23.60s |
| `BM-0218` | `Rule 92073` (Lv.6) | Powershell executing certutil to decode a file | `FALSE_POSITIVE` | 15.68s |
| `BM-0223` | `Rule 92041` (Lv.10) | Value added to registry key has Base64-like pattern | `FALSE_POSITIVE` | 16.47s |
| `BM-0225` | `Rule 92041` (Lv.10) | Value added to registry key has Base64-like pattern | `FALSE_POSITIVE` | 26.61s |
| `BM-0227` | `Rule 92041` (Lv.10) | Value added to registry key has Base64-like pattern | `FALSE_POSITIVE` | 25.79s |
| `BM-0236` | `Rule 92018` (Lv.13) | CertUtil.exe used to decode binary file | `FALSE_POSITIVE` | 29.18s |

### 5.2. Cảnh báo giả chưa lọc được — FP (`6` ca: `6` ca `SUSPICIOUS`, `0` ca `TRUE_POSITIVE`)

| Mã mẫu | Rule (Level) | Mô tả cảnh báo | AI phán quyết | Latency |
| :--- | :---: | :--- | :---: | :---: |
| `BM-0012` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | `SUSPICIOUS` | 87.83s |
| `BM-0168` | `Rule 92213` (Lv.15) | Executable file dropped in folder commonly used by malware | `SUSPICIOUS` | 95.20s |
| `BM-0170` | `Rule 92213` (Lv.15) | Executable file dropped in folder commonly used by malware | `SUSPICIOUS` | 32.55s |
| `BM-0172` | `Rule 92213` (Lv.15) | Executable file dropped in folder commonly used by malware | `SUSPICIOUS` | 31.50s |
| `BM-0232` | `Rule 92213` (Lv.15) | Executable file dropped in folder commonly used by malware | `SUSPICIOUS` | 28.63s |
| `BM-0234` | `Rule 92213` (Lv.15) | Executable file dropped in folder commonly used by malware | `SUSPICIOUS` | 18.15s |

### 5.3. Ca chưa kết luận / Lỗi hệ thống (`120` ca)

| Mã mẫu | Loại | Rule (Level) | Mô tả cảnh báo | Latency |
| :--- | :---: | :---: | :--- | :---: |
| `BM-0003` | `UNKNOWN` | `Rule 60110` (Lv.8) | User account changed | 24.07s |
| `BM-0004` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 28.14s |
| `BM-0005` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 23.65s |
| `BM-0006` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 23.26s |
| `BM-0007` | `UNKNOWN` | `Rule 19011` (Lv.9) | CIS Microsoft Windows 10 Enterprise Benchmark v1.12.0: Ensure '… | 18.48s |
| `BM-0008` | `UNKNOWN` | `Rule 80710` (Lv.10) | Auditd: Device enables promiscuous mode. | 23.43s |
| `BM-0009` | `UNKNOWN` | `Rule 80710` (Lv.10) | Auditd: Device enables promiscuous mode. | 23.16s |
| `BM-0010` | `UNKNOWN` | `Rule 80710` (Lv.10) | Auditd: Device enables promiscuous mode. | 14.17s |
| `BM-0011` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 27.91s |
| `BM-0013` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 26.74s |
| `BM-0014` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 27.67s |
| `BM-0015` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 16.24s |
| `BM-0016` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 25.74s |
| `BM-0017` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 18.15s |
| `BM-0018` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 14.12s |
| `BM-0019` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 14.49s |
| `BM-0023` | `UNKNOWN` | `Rule 80710` (Lv.10) | Auditd: Device enables promiscuous mode. | 24.89s |
| `BM-0040` | `UNKNOWN` | `Rule 2902` (Lv.7) | New dpkg (Debian Package) installed. | 18.98s |
| `BM-0045` | `UNKNOWN` | `Rule 550` (Lv.7) | Integrity checksum changed. | 13.14s |
| `BM-0053` | `UNKNOWN` | `Rule 2902` (Lv.7) | New dpkg (Debian Package) installed. | 20.78s |
| `BM-0054` | `UNKNOWN` | `Rule 2904` (Lv.7) | Dpkg (Debian Package) half configured. | 16.56s |
| `BM-0062` | `UNKNOWN` | `Rule 2902` (Lv.7) | New dpkg (Debian Package) installed. | 21.82s |
| `BM-0064` | `UNKNOWN` | `Rule 2903` (Lv.7) | Dpkg (Debian Package) removed. | 23.08s |
| `BM-0066` | `UNKNOWN` | `Rule 2903` (Lv.7) | Dpkg (Debian Package) removed. | 17.71s |
| `BM-0067` | `UNKNOWN` | `Rule 2903` (Lv.7) | Dpkg (Debian Package) removed. | 19.01s |

- *Lưu ý: Bảng trên hiển thị tối đa 25 dòng/nhóm; toàn bộ `146` ca được lưu đầy đủ trong CSV.*

- Chi tiết lý do suy luận (`reasoning_excerpt`) và danh sách tool đã gọi (`tools_called`) của từng mẫu lỗi được lưu sạch ở file [`errors_v1_qwen35.csv`](errors_v1_qwen35.csv) (mở trực tiếp bằng Excel).

## 6. Đánh giá riêng kiến trúc vận hành thực tế: AFC (Alert → Finding → Case)

- **Nguồn dữ liệu luồng AFC:** `benchmark/results/predictions_v1_qwen35_afc.jsonl` *(chi tiết nén luồng & giảm tải SLM của dòng tham khảo không nổi bật ở bảng chính Mục 2 — không gộp vào KPI chính hay biểu đồ đối sánh)*

| Chỉ số AFC (Stateful Stream) | Kết quả | Ghi chú |
| :--- | :---: | :--- |
| **Quy mô gom nhóm** | **318** alerts → **122** Findings / **25** Cases | Độ nén theo Case/Finding trên chuỗi thời gian |
| **Số lượt gọi SLM & Giảm tải** | **137/318** lượt (**56.9%** giảm tải) | Tránh gọi lặp Qwen cho alert trùng Finding |
| **Overall Accuracy (theo từng alert kế thừa)** | **51.57%** (`164/318`) | F1 `86.53%` · Bỏ sót `31` TP (`FNR 22.63%`) |
| **Giảm cảnh báo giả (Overall FP Reduction)** | **34.94%** (`58/166`) | Kế thừa kết quả lọc từ Finding & Tailer |
| **Tổng thời gian xử lý luồng (Total Latency)** | **3778.2s** (Mean `11.88s`/alert) | P50 `0.00s` · P95 `37.25s` |
| **An toàn hành động & Safety Gate** | **0 mẫu sai** (`0.00%`) | `0` hành động sai trên FP · Safety Gate chặn `13` lệnh |

| Giai đoạn xử lý trong luồng AFC (`afc_dedup_stage`) | Số cảnh báo | Tỷ trọng |
| :--- | :---: | :---: |
| Phân tích qua SLM (Finding mới / novelty / burst) (`slm_analyzed`) | `137` | `43.1%` |
| Chặn lặp tại Tailer (cooldown window) (`tailer_cooldown`) | `134` | `42.1%` |
| Gom Finding (kế thừa phán quyết, bỏ qua gọi SLM) (`finding_dedup`) | `47` | `14.8%` |
