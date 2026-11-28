# BÁO CÁO ĐÁNH GIÁ PHÂN LOẠI CẢNH BÁO SOC AI AGENT (`pilot_v0`)

- **File kết quả:** `benchmark/results/predictions_pilot_v0.jsonl`
- **Tổng số mẫu đánh giá:** `31` (Ground Truth: `13` TRUE_POSITIVE, `18` FALSE_POSITIVE)
- **Quy ước nhãn SUSPICIOUS:** `positive`

## 1. Tóm tắt 3 chỉ số cốt lõi

| Chỉ số | Giá trị đạt được | Công thức & Ghi chú |
| :--- | :---: | :--- |
| **1. Tỷ lệ giảm cảnh báo giả (FP Reduction Rate)** | **61.11%** (11/18) | `TN / (TN + FP)` |
| **2. Bỏ sót cảnh báo thật (Missed True Alerts / FNR)** | **3 ca (23.08%)** | `FN / (TP + FN)` |
| **3. Thời gian xử lý mỗi cảnh báo (Latency)** | Mean: **38.147s** · P50: **34.245s** · P95: **57.830s** | Đo qua `time.perf_counter()` trên 31 mẫu hoàn tất (LLM-invoked 31 mẫu: Mean 38.147s) |

## 2. So sánh với Luật Wazuh mặc định (Baseline)

| Phương pháp | FP Reduction `TN/(TN+FP)` | Missed TP (`FN`) | FNR `FN/(TP+FN)` | Accuracy | Precision | Recall | F1-Score | Latency (Mean / P50 / P95) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Baseline 1: Wazuh mặc định (level >= 6) | **0.00%** | 0 | **0.00%** | 41.94% | 41.94% | 100.00% | 59.09% | ~0.000s (Static) |
| Baseline 2: Wazuh siết ngưỡng (level >= 10) | **66.67%** | 7 | **53.85%** | 58.06% | 50.00% | 46.15% | 48.00% | ~0.000s (Static) |
| **Hệ thống đề xuất: Wazuh + AI Agent (`qwen3.5:4b`)** | **61.11%** | 3 | **23.08%** | 67.74% | 58.82% | 76.92% | 66.67% | 38.147s / 34.245s / 57.830s |

## 3. Ma trận nhầm lẫn (Confusion Matrix) & Chỉ số tham khảo

| Ground Truth \ Dự đoán | Predicted POSITIVE | Predicted NEGATIVE | UNKNOWN | ERROR | Tổng GT |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **TRUE_POSITIVE (Tấn công thật)** | **TP = 10** | **FN = 3** | 0 | 0 | 13 |
| **FALSE_POSITIVE (Cảnh báo giả)** | **FP = 7** | **TN = 11** | 0 | 0 | 18 |

- **Accuracy:** `67.74%` | **Precision:** `58.82%` | **Recall:** `76.92%` | **F1-Score:** `66.67%`

## 4. Thống kê chi tiết theo từng nhóm kịch bản (`scenario_group`)

| Kịch bản (`scenario_group`) | Tổng | TP | FP | TN | FN | UNK/ERR | Accuracy | FP Reduction | FNR | Mean Latency |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `attack_pilot` | 13 | 10 | 0 | 0 | 3 | 0 | 76.9% | N/A | 23.1% | 37.180s |
| `benign_admin_pilot` | 18 | 0 | 7 | 11 | 0 | 0 | 61.1% | 61.1% | N/A | 38.846s |

## 5. Danh sách lỗi phục vụ phân tích Vòng 2

- Đã xuất `10` mẫu cần rà soát (`FN`, `FP`, `UNKNOWN`, `ERROR`) ra file: `/home/oem/mini-soc-docker/benchmark/results/errors_pilot_v0.csv`

| Sample ID | Loại lỗi | Scenario | Rule ID (Lv) | Ground Truth -> Pred | Tools | Trích đoạn lý do |
| :--- | :---: | :--- | :---: | :--- | :--- | :--- |
| `BM-0021` | **FN** | `attack_pilot` | `5712` (Lv.10) | `TRUE_POSITIVE` -> `FALSE_POSITIVE` | `tool_check_ip_reputation;tool_check_ip_context;tool_lookup_mitre_attack` | ## PHÂN TÍCH CASE CASE-0001 - CANH BÁO SOC ### 1. THÔNG TIN CHI TIẾT CANH BÁO / Trường / Giá trị / /--------/---------/  |
| `BM-0024` | **FN** | `attack_pilot` | `5551` (Lv.10) | `TRUE_POSITIVE` -> `FALSE_POSITIVE` | `tool_check_ip_reputation;tool_check_ip_context;tool_lookup_mitre_attack` | ## PHÂN TÍCH CANH BÁO SOC - CASE-0001 ### 1. THÔNG TIN CHI TIẾT CANH BÁO / Trường / Giá trị / /--------/---------/ / **S |
| `BM-0025` | **FN** | `attack_pilot` | `100200` (Lv.7) | `TRUE_POSITIVE` -> `FALSE_POSITIVE` | `tool_check_ip_context;tool_check_ip_context;tool_check_ip_reputation;tool_lookup_mitre_attack;tool_lookup_mitre_attack;tool_check_ip_reputation` | ## PHÂN TÍCH CANH BÁO SOC - CASE CASE-0001 ### 1. THÔNG TIN CHI TIẾT CANH BÁO / Trường / Giá trị / /--------/---------/  |
| `BM-0007` | **FP** | `benign_admin_pilot` | `5901` (Lv.8) | `FALSE_POSITIVE` -> `SUSPICIOUS` | `tool_check_ip_context;tool_query_misp_ioc;tool_check_ip_reputation;tool_wazuh_endpoint_response` | ## PHÂN TÍCH CASE CASE-0001 (ENDPOINT) - ALERT ĐẦU TIÊN ### DỮ LIỆU NHẬN THẤY: / Trường / Giá trị / /--------/---------/ |
| `BM-0008` | **FP** | `benign_admin_pilot` | `5902` (Lv.8) | `FALSE_POSITIVE` -> `SUSPICIOUS` | `tool_check_ip_context;tool_lookup_mitre_attack;tool_query_misp_ioc;tool_lookup_mitre_attack;tool_wazuh_endpoint_response` | ## PHÂN TÍCH CASE CASE-0001 - SOC ANALYST REPORT --- ### 1. THREAT INTELLIGENCE CHECK / Chỉ số / Kết quả / /--------/--- |
| `BM-0009` | **FP** | `benign_admin_pilot` | `550` (Lv.7) | `FALSE_POSITIVE` -> `SUSPICIOUS` | `tool_check_file_hash;tool_check_file_hash;tool_lookup_mitre_attack;tool_check_ip_context;tool_query_misp_ioc` | ## PHÂN TÍCH CASE-0001 - ALERT ĐẦU TIÊN ### 1. THÔNG TIN BẢO VỆ HỆ THỐNG / Trường / Giá trị / /--------/---------/ / **C |
| `BM-0012` | **FP** | `benign_admin_pilot` | `92213` (Lv.15) | `FALSE_POSITIVE` -> `SUSPICIOUS` | `tool_lookup_mitre_attack;tool_lookup_mitre_attack;tool_lookup_mitre_attack;tool_check_ip_context` | # PHÂN TÍCH CASE SOC - CASE-0001 ## Tổng hợp kết quả tra cứu: ### 1. MITRE ATT&CK / Tra cứu / Kết quả / /---------/----- |
| `BM-0013` | **FP** | `benign_admin_pilot` | `92057` (Lv.12) | `FALSE_POSITIVE` -> `SUSPICIOUS` | `tool_check_file_hash;tool_lookup_mitre_attack;tool_check_ip_context;tool_query_misp_ioc;tool_query_misp_ioc;tool_wazuh_endpoint_response` | ## PHÂN TÍCH CASE CASE-0001 - SOC ANALYST REPORT ### DỮ LIỆU ĐẦU VÀO / Trường / Giá trị / /--------/---------/ / Agent I |
| `BM-0015` | **FP** | `benign_admin_pilot` | `92073` (Lv.6) | `FALSE_POSITIVE` -> `SUSPICIOUS` | `tool_check_file_hash;tool_check_file_hash;tool_wazuh_endpoint_response` | ## PHÂN TÍCH CASE-0001 - ALERT ĐẦU TIÊN (CASE MEMORY) ### DỮ LIỆU NHẬN THẤY: / Trường / Giá trị / /--------/---------/ / |
| `BM-0017` | **FP** | `benign_admin_pilot` | `92203` (Lv.6) | `FALSE_POSITIVE` -> `SUSPICIOUS` | `tool_check_ip_context;tool_lookup_mitre_attack;tool_query_misp_ioc;tool_lookup_mitre_attack;tool_check_ip_reputation;tool_decode_base64` | Thinking Process: 1. **Analyze the Request:** * Role: AI SOC Analyst (Senior Level). * Task: Analyze a specific security |
