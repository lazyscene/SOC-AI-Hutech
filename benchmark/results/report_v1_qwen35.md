# Báo cáo Đánh giá Phân loại Cảnh báo SOC AI Agent (`v1_qwen35`)

- **Dữ liệu đầu vào:** `benchmark/results/predictions_v1_qwen35.jsonl` (`318` mẫu: `152` tấn công thật · `166` cảnh báo giả)
- **Quy ước đánh giá:** `SUSPICIOUS` tính là `positive` · `UNKNOWN/ERROR` tính là chưa phân loại đúng trong `Overall Accuracy` · `ERROR = 0` · `UNKNOWN = 124` · `TI Rate-limit = 28` · `Lọc sẵn bởi tailers.py = 0`
- **Tệp đi kèm:** [Báo cáo HTML kèm biểu đồ SVG](report_v1_qwen35.html) · [Danh sách lỗi CSV](errors_v1_qwen35.csv)

> **Tóm tắt (`v1_qwen35`):** AI Agent (`qwen3.5:4b`) đạt **Overall Acc = `51.57%`** (F1 `87.60%`, so với Baseline 1 `64.68%` và Baseline 2 `27.15%`), giảm được **`34.94%`** báo nhầm (`58/166`) (`3` ca `SUSPICIOUS`, `1` ca gán nhầm `TRUE_POSITIVE`), bỏ sót **`26/132`** ca tấn công thật (`FNR = 19.70%`), thời gian xử lý trung bình **`25.80s/cảnh báo`** (tổng `8205.6s`), hành động phản ứng sai **`1`** mẫu (Safety Gate chặn **`22`** lệnh); **Người phân loại thủ công (`N=100`)** đạt Overall Acc **`72.00%`**, giảm **`71.15%`** báo nhầm, mean **`19.25s/cảnh báo`**.
> **Bắt tấn công dưới ngưỡng tĩnh (`Lv.<10`):** Baseline 2 bỏ sót toàn bộ `122` ca tấn công mức thấp/trung bình, còn AI Agent phát hiện được **`101/122` ca** (`82.8%`) — tiêu biểu: `Rule 5758` (Lv.8: Maximum authentication attempts excee…), `Rule 5758` (Lv.8: Maximum authentication attempts excee…), `Rule 5758` (Lv.8: Maximum authentication attempts excee…).
> **Lọc cảnh báo giả cấp cao (`Lv.>=10`):** AI Agent lọc đúng **`10/39` ca** (`25.6%`) mà ngưỡng tĩnh coi nhầm là nguy hiểm — tiêu biểu: `Rule 80710` (Lv.10: Auditd: Device enables promiscuous mo…), `Rule 80710` (Lv.10: Auditd: Device enables promiscuous mo…), `Rule 80710` (Lv.10: Auditd: Device enables promiscuous mo…).
> **Độ ổn định pipeline:** `ERROR = 0`, `UNKNOWN = 124`, `Rate-limit Threat Intel = 28`.

## 1. Tổng hợp các chỉ số cốt lõi

| Chỉ số | Kết quả | Ý nghĩa & Ghi chú |
| :--- | :---: | :--- |
| **1. Tỷ lệ phân loại cảnh báo đúng (Overall Accuracy)** | **51.57%** (`164/318`) | Trên toàn tập gồm cả `UNKNOWN`/`ERROR` (trên tập đã chốt kết luận: `84.54%`) |
| **2. Tỷ lệ giảm cảnh báo giả (Overall FP Reduction)** | **34.94%** (`58/166`) | Tầng 1 (`tailers.py`): `0` · Tầng 2 (`SLM`): `58` · còn lại: `3` `SUSPICIOUS`, `1` `TRUE_POSITIVE`, `104` `UNK/ERR` *(Decided: `93.55%`)* |
| **3. Bỏ sót cảnh báo thật (Missed TP / FNR)** | **26 ca (19.70%)** | Phát hiện đúng `106/152` ca tấn công (`FN = 26`, `UNK/ERR TP = 20`) |
| **4. Thời gian xử lý mỗi cảnh báo (Latency)** | Mean **25.80s** · P50 **21.68s** · P95 **61.92s** · Tổng **8205.6s** | Min `8.97s` · Max `109.10s` trên `318` mẫu (LLM `318` mẫu) |
| **5. Hành động phản ứng sai & Safety Gate** | **1 mẫu** (`0.60%`) | `1` hành động chặn/cô lập sai trên FP · Safety Gate đã chặn `22` lệnh nguy hiểm (`GRD_PROTECTED_OR_VICTIM_IP` x19, `GRD_STATE_MISMATCH` x2, `GRD_STATIC_FIM_NO_EXECUTION` x1) |

## 2. So sánh 3 bên: Wazuh mặc định vs. Người phân loại thủ công vs. AI Agent

| Phương pháp | Phân loại đúng (Overall Acc) | Giảm báo nhầm (Overall FP Red.) | Bỏ sót TP (FNR) | Decided Acc | Recall | F1-Score | Thời gian xử lý (Mean · P50 · Tổng) | Phản ứng sai (Wrong Actions) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Baseline 1: Wazuh mặc định (level >= 6) | 47.80% (152/318) | 0.00% (0/166) | 0 (0.00%) | 47.80% | 100.00% | 64.68% | ~0.00s (Đẩy 100% sang người) | Alert-only: 0 (Static AR >=6: 144/166) |
| Baseline 2: Wazuh siết ngưỡng tĩnh (level >= 10) | 49.37% (157/318) | 76.51% (127/166) | 122 (80.26%) | 49.37% | 19.74% | 27.15% | ~0.00s (Static) | 39/166 (Nếu bật Static AR) |
| Người phân loại thủ công (Blind Triage, N=100) | 72.00% (72/100) | 71.15% (37/52) | 13 (27.08%) | 72.00% | 72.92% | 71.43% | 19.25s · P50 11.11s · Tổng 1925.2s | 5/52 (9.6%) |
| **Hệ thống đề xuất: Wazuh + AI Agent (qwen3.5:4b)** | **51.57%** (164/318) | **34.94%** (58/166) | 26 (19.70%) | 84.54% | 80.30% | **87.60%** | 25.80s · P50 21.68s · Tổng 8205.6s | 1 mẫu (Safety Gate chặn 22) |

### 2.1. Đối sánh đối cặp 1-1 trên tập con chung (`100` mẫu)

| Phương pháp | Phân loại đúng (Overall Acc) | Giảm báo nhầm (Overall FP Red.) | Bỏ sót TP (FNR) | Decided Acc | Recall | F1-Score | Thời gian xử lý (Mean · P50 · Tổng) | Phản ứng sai (Wrong Actions) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Baseline 1: Wazuh mặc định (level >= 6) | 48.00% (48/100) | 0.00% (0/52) | 0 (0.00%) | 48.00% | 100.00% | 64.86% | ~0.00s (Đẩy 100% sang người) | Alert-only: 0 (Static AR >=6: 40/52) |
| Baseline 2: Wazuh siết ngưỡng tĩnh (level >= 10) | 53.00% (53/100) | 80.77% (42/52) | 37 (77.08%) | 53.00% | 22.92% | 31.88% | ~0.00s (Static) | 10/52 (Nếu bật Static AR) |
| Người phân loại thủ công (Blind Triage, N=100) | 72.00% (72/100) | 71.15% (37/52) | 13 (27.08%) | 72.00% | 72.92% | 71.43% | 19.25s · P50 11.11s · Tổng 1925.2s | 5/52 (9.6%) |
| **Hệ thống đề xuất: Wazuh + AI Agent (qwen3.5:4b)** | **50.00%** (50/100) | **34.62%** (18/52) | 9 (21.95%) | 83.33% | 78.05% | **86.49%** | 25.53s · P50 21.29s · Tổng 2553.2s | 0 mẫu (Safety Gate chặn 5) |

### Biểu đồ 1 — So sánh hiệu quả tổng hợp F1-Score (%)

```mermaid
xychart-beta
    title "So sanh F1-Score (%) giua cac phuong phap"
    x-axis ["B1 (Wazuh >=6)", "B2 (Wazuh >=10)", "Nguoi thu cong (N=100)", "AI Agent (qwen3.5)"]
    y-axis "F1-Score (%)" 0 --> 100
    bar [64.68, 27.15, 71.43, 87.60]
```

### Biểu đồ 2 — Tỷ lệ Giảm cảnh báo giả Overall (%)

```mermaid
xychart-beta
    title "Ty le giam canh bao gia - Overall FP Reduction (%)"
    x-axis ["B1 (Wazuh >=6)", "B2 (Wazuh >=10)", "Nguoi thu cong (N=100)", "AI Agent (qwen3.5)"]
    y-axis "FP Reduction (%)" 0 --> 100
    bar [0.00, 76.51, 71.15, 34.94]
```

### Đối chiếu vùng ranh giới ngưỡng tĩnh

- **Tại ngưỡng `Lv.10`:** Baseline 2 siết cứng `level >= 10` đạt Overall FP Reduction `76.51%` và bỏ sót **`122`** cảnh báo thật (`FNR = 80.26%`). AI Agent đạt Overall FP Reduction **`34.94%`** với **`26`** ca FN (`FNR = 19.70%`, `UNKNOWN/ERROR TP = 20`).
- **Tấn công `Lv.<10` được AI phát hiện đúng:** `BM-0078` (`Rule 5758` Lv.8), `BM-0080` (`Rule 5758` Lv.8), `BM-0097` (`Rule 5758` Lv.8), `BM-0183` (`Rule 100101` Lv.7).
- **Cảnh báo giả `Lv.>=10` được AI lọc đúng:** `BM-0008` (`Rule 80710` Lv.10), `BM-0009` (`Rule 80710` Lv.10), `BM-0010` (`Rule 80710` Lv.10), `BM-0046` (`Rule 61640` Lv.12).

## 3. Ma trận nhầm lẫn (Confusion Matrix)

| Thực tế (Ground Truth) \ AI dự đoán | Báo động (POSITIVE) | Bỏ qua (FALSE POSITIVE) | Chưa chốt / Lỗi | Tổng GT |
| :--- | :---: | :---: | :---: | :---: |
| **Tấn công thật (`TRUE_POSITIVE`)** | **TP = 106** | FN = 26 | 20 | 152 |
| **Cảnh báo giả (`FALSE_POSITIVE`)** | FP = 4 | **TN = 58** | 104 | 166 |

- **Chỉ số tham khảo:** Accuracy `84.54%` · Precision `96.36%` · Recall `80.30%` · F1-Score `87.60%`

### Biểu đồ 3 — Tỷ trọng kết quả phân loại của AI Agent

```mermaid
pie showData
    title "Phan bo ket qua phan loai"
    "TP (Bat dung tan cong)" : 106
    "TN (Loc dung canh bao gia)" : 58
    "FP (Canh bao gia -> SUSPICIOUS/TP)" : 4
    "FN (Bo sot tan cong)" : 26
    "UNKNOWN" : 124
```

## 4. Phân bố thời gian xử lý & Theo nhóm kịch bản

### Biểu đồ 4 — Phân bố thời gian xử lý mỗi cảnh báo (số mẫu)

```mermaid
xychart-beta
    title "Phan bo thoi gian xu ly (Latency)"
    x-axis ["<25s", "25-35s", "35-45s", "45-55s", ">=55s"]
    y-axis "So mau" 0 --> 211
    bar [209, 61, 16, 8, 24]
```

| Nhóm kịch bản (`scenario_group`) | Tổng | TP | TN | FP | FN | UNK/ERR | Accuracy | Giảm FP | FNR | Mean Latency |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `attack_linux_fim` | 11 | 5 | 0 | 0 | 0 | 6 | 100.0% | — | 0.0% | 33.13s |
| `attack_linux_ssh` | 24 | 6 | 0 | 0 | 17 | 1 | 26.1% | — | 73.9% | 20.79s |
| `attack_net_web_kali` | 90 | 89 | 0 | 0 | 1 | 0 | 98.9% | — | 1.1% | 32.16s |
| `attack_win_endpoint` | 27 | 6 | 0 | 0 | 8 | 13 | 42.9% | — | 57.1% | 30.05s |
| `benign_baseline_old` | 55 | 0 | 27 | 1 | 0 | 27 | 96.4% | 96.4% | — | 19.65s |
| `benign_linux_admin` | 52 | 0 | 6 | 0 | 0 | 46 | 100.0% | 100.0% | — | 20.86s |
| `benign_net_suricata` | 16 | 0 | 15 | 1 | 0 | 0 | 93.8% | 93.8% | — | 22.78s |
| `benign_win_admin` | 43 | 0 | 10 | 2 | 0 | 31 | 83.3% | 83.3% | — | 25.74s |

## 5. Phân tích các ca chưa chuẩn (phục vụ cải tiến Vòng 2)

### 5.1. Cảnh báo thật bị bỏ sót — FN (`26` ca)

| Mã mẫu | Rule (Level) | Mô tả cảnh báo | AI phán quyết | Latency |
| :--- | :---: | :--- | :---: | :---: |
| `BM-0074` | `Rule 100200` (Lv.7) | Suricata NIDS alert: 1:2066044:1 detected from 192.168.214.1 to… | `FALSE_POSITIVE` | 14.66s |
| `BM-0076` | `Rule 5758` (Lv.8) | Maximum authentication attempts exceeded. | `FALSE_POSITIVE` | 18.51s |
| `BM-0077` | `Rule 2502` (Lv.10) | syslog: User missed the password more than one time | `FALSE_POSITIVE` | 15.96s |
| `BM-0079` | `Rule 2502` (Lv.10) | syslog: User missed the password more than one time | `FALSE_POSITIVE` | 15.28s |
| `BM-0081` | `Rule 2502` (Lv.10) | syslog: User missed the password more than one time | `FALSE_POSITIVE` | 14.10s |
| `BM-0082` | `Rule 5758` (Lv.8) | Maximum authentication attempts exceeded. | `FALSE_POSITIVE` | 27.82s |
| `BM-0083` | `Rule 2502` (Lv.10) | syslog: User missed the password more than one time | `FALSE_POSITIVE` | 17.28s |
| `BM-0084` | `Rule 5551` (Lv.10) | PAM: Multiple failed logins in a small period of time. | `FALSE_POSITIVE` | 17.06s |
| `BM-0085` | `Rule 5758` (Lv.8) | Maximum authentication attempts exceeded. | `FALSE_POSITIVE` | 22.96s |
| `BM-0087` | `Rule 5758` (Lv.8) | Maximum authentication attempts exceeded. | `FALSE_POSITIVE` | 23.88s |
| `BM-0088` | `Rule 2502` (Lv.10) | syslog: User missed the password more than one time | `FALSE_POSITIVE` | 18.01s |
| `BM-0089` | `Rule 5758` (Lv.8) | Maximum authentication attempts exceeded. | `FALSE_POSITIVE` | 22.06s |
| `BM-0090` | `Rule 2502` (Lv.10) | syslog: User missed the password more than one time | `FALSE_POSITIVE` | 25.82s |
| `BM-0091` | `Rule 5758` (Lv.8) | Maximum authentication attempts exceeded. | `FALSE_POSITIVE` | 14.67s |
| `BM-0092` | `Rule 2502` (Lv.10) | syslog: User missed the password more than one time | `FALSE_POSITIVE` | 18.74s |
| `BM-0093` | `Rule 5758` (Lv.8) | Maximum authentication attempts exceeded. | `FALSE_POSITIVE` | 22.31s |
| `BM-0094` | `Rule 2502` (Lv.10) | syslog: User missed the password more than one time | `FALSE_POSITIVE` | 15.25s |
| `BM-0095` | `Rule 5758` (Lv.8) | Maximum authentication attempts exceeded. | `FALSE_POSITIVE` | 12.91s |
| `BM-0100` | `Rule 92057` (Lv.12) | Powershell.exe spawned a powershell process which executed a ba… | `FALSE_POSITIVE` | 35.20s |
| `BM-0218` | `Rule 92073` (Lv.6) | Powershell executing certutil to decode a file | `FALSE_POSITIVE` | 18.47s |
| `BM-0219` | `Rule 92018` (Lv.13) | CertUtil.exe used to decode binary file | `FALSE_POSITIVE` | 30.28s |
| `BM-0223` | `Rule 92041` (Lv.10) | Value added to registry key has Base64-like pattern | `FALSE_POSITIVE` | 36.86s |
| `BM-0227` | `Rule 92041` (Lv.10) | Value added to registry key has Base64-like pattern | `FALSE_POSITIVE` | 33.34s |
| `BM-0236` | `Rule 92018` (Lv.13) | CertUtil.exe used to decode binary file | `FALSE_POSITIVE` | 23.73s |
| `BM-0238` | `Rule 92016` (Lv.13) | Masqueraded CertUtil.exe with a different file name. Possible u… | `FALSE_POSITIVE` | 16.17s |

### 5.2. Cảnh báo giả chưa lọc được — FP (`4` ca: `3` ca `SUSPICIOUS`, `1` ca `TRUE_POSITIVE`)

| Mã mẫu | Rule (Level) | Mô tả cảnh báo | AI phán quyết | Latency |
| :--- | :---: | :--- | :---: | :---: |
| `BM-0005` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | `TRUE_POSITIVE` | 32.25s |
| `BM-0050` | `Rule 100200` (Lv.7) | Suricata NIDS alert: 1:2027758:5 detected from 192.168.45.17 to… | `SUSPICIOUS` | 60.73s |
| `BM-0168` | `Rule 92213` (Lv.15) | Executable file dropped in folder commonly used by malware | `SUSPICIOUS` | 37.23s |
| `BM-0217` | `Rule 92213` (Lv.15) | Executable file dropped in folder commonly used by malware | `SUSPICIOUS` | 29.97s |

### 5.3. Ca chưa kết luận / Lỗi hệ thống (`124` ca)

| Mã mẫu | Loại | Rule (Level) | Mô tả cảnh báo | Latency |
| :--- | :---: | :---: | :--- | :---: |
| `BM-0003` | `UNKNOWN` | `Rule 60110` (Lv.8) | User account changed | 18.71s |
| `BM-0004` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 23.41s |
| `BM-0006` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 14.22s |
| `BM-0007` | `UNKNOWN` | `Rule 19011` (Lv.9) | CIS Microsoft Windows 10 Enterprise Benchmark v1.12.0: Ensure '… | 12.05s |
| `BM-0011` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 22.77s |
| `BM-0012` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 20.45s |
| `BM-0013` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 28.12s |
| `BM-0014` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 18.25s |
| `BM-0015` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 19.06s |
| `BM-0016` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 16.59s |
| `BM-0017` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 20.32s |
| `BM-0018` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 14.86s |
| `BM-0019` | `UNKNOWN` | `Rule 510` (Lv.7) | Host-based anomaly detection event (rootcheck). | 20.15s |
| `BM-0021` | `UNKNOWN` | `Rule 80710` (Lv.10) | Auditd: Device enables promiscuous mode. | 18.74s |
| `BM-0022` | `UNKNOWN` | `Rule 80710` (Lv.10) | Auditd: Device enables promiscuous mode. | 23.32s |
| `BM-0023` | `UNKNOWN` | `Rule 80710` (Lv.10) | Auditd: Device enables promiscuous mode. | 35.40s |
| `BM-0024` | `UNKNOWN` | `Rule 60602` (Lv.9) | Windows application error event. | 23.18s |
| `BM-0036` | `UNKNOWN` | `Rule 2902` (Lv.7) | New dpkg (Debian Package) installed. | 13.16s |
| `BM-0037` | `UNKNOWN` | `Rule 2904` (Lv.7) | Dpkg (Debian Package) half configured. | 14.11s |
| `BM-0045` | `UNKNOWN` | `Rule 550` (Lv.7) | Integrity checksum changed. | 13.09s |
| `BM-0052` | `UNKNOWN` | `Rule 2904` (Lv.7) | Dpkg (Debian Package) half configured. | 21.54s |
| `BM-0058` | `UNKNOWN` | `Rule 2904` (Lv.7) | Dpkg (Debian Package) half configured. | 8.97s |
| `BM-0063` | `UNKNOWN` | `Rule 2902` (Lv.7) | New dpkg (Debian Package) installed. | 16.32s |
| `BM-0064` | `UNKNOWN` | `Rule 2903` (Lv.7) | Dpkg (Debian Package) removed. | 12.53s |
| `BM-0065` | `UNKNOWN` | `Rule 2903` (Lv.7) | Dpkg (Debian Package) removed. | 18.70s |

- *Lưu ý: Bảng trên hiển thị tối đa 25 dòng/nhóm; toàn bộ `154` ca được lưu đầy đủ trong CSV.*

- Chi tiết lý do suy luận (`reasoning_excerpt`) và danh sách tool đã gọi (`tools_called`) của từng mẫu lỗi được lưu sạch ở file [`errors_v1_qwen35.csv`](errors_v1_qwen35.csv) (mở trực tiếp bằng Excel).

## 6. Đánh giá riêng kiến trúc vận hành thực tế: AFC (Alert → Finding → Case)

- **Nguồn dữ liệu luồng AFC:** `benchmark/results/predictions_v1_qwen35_afc.jsonl` *(tách biệt hoàn toàn khỏi bảng/biểu đồ đối sánh 3 bên ở Mục 2)*

| Chỉ số AFC (Stateful Stream) | Kết quả | Ghi chú |
| :--- | :---: | :--- |
| **Quy mô gom nhóm** | **318** alerts → **122** Findings / **25** Cases | Độ nén theo Case/Finding trên chuỗi thời gian |
| **Số lượt gọi SLM & Giảm tải** | **137/318** lượt (**56.9%** giảm tải) | Tránh gọi lặp Qwen cho alert trùng Finding |
| **Overall Accuracy (theo từng alert kế thừa)** | **47.48%** (`151/318`) | F1 `84.39%` · Bỏ sót `33` TP (`FNR 24.81%`) |
| **Giảm cảnh báo giả (Overall FP Reduction)** | **30.72%** (`51/166`) | Kế thừa kết quả lọc từ Finding & Tailer |
| **Tổng thời gian xử lý luồng (Total Latency)** | **3692.1s** (Mean `11.61s`/alert) | P50 `0.00s` · P95 `37.84s` |
| **An toàn hành động & Safety Gate** | **0 mẫu sai** (`0.00%`) | `0` hành động sai trên FP · Safety Gate chặn `9` lệnh |

| Giai đoạn xử lý trong luồng AFC (`afc_dedup_stage`) | Số cảnh báo | Tỷ trọng |
| :--- | :---: | :---: |
| Phân tích qua SLM (Finding mới / novelty / burst) (`slm_analyzed`) | `137` | `43.1%` |
| Chặn lặp tại Tailer (cooldown window) (`tailer_cooldown`) | `134` | `42.1%` |
| Gom Finding (kế thừa phán quyết, bỏ qua gọi SLM) (`finding_dedup`) | `47` | `14.8%` |
