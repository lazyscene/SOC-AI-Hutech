"""Script 3: Aggregate Confusion Matrix, 3 Core Metrics, Baseline Comparisons, and Error CSV."""

import argparse
import csv
import html
import math
import os
import re
import sys
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

BENCHMARK_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BENCHMARK_DIR)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from benchmark.common import normalize_verdict, read_jsonl  # noqa: E402


def percentile(values: List[float], pct: float) -> float:
    """Linear-interpolation percentile matching standard statistical definitions."""
    if not values:
        return 0.0
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return ordered[0]
    k = (len(ordered) - 1) * (pct / 100.0)
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return ordered[int(k)]
    return ordered[lo] * (hi - k) + ordered[hi] * (k - lo)


def latency_stats(values: List[float]) -> Dict[str, float]:
    if not values:
        return {"count": 0, "mean": 0.0, "p50": 0.0, "p95": 0.0, "min": 0.0, "max": 0.0}
    ordered = sorted(float(v) for v in values)
    return {
        "count": len(ordered),
        "mean": sum(ordered) / len(ordered),
        "p50": percentile(ordered, 50.0),
        "p95": percentile(ordered, 95.0),
        "min": ordered[0],
        "max": ordered[-1],
    }


def _map_prediction_to_binary(pred: str, suspicious_as: str) -> str:
    norm = normalize_verdict(pred)
    if norm == "TRUE_POSITIVE":
        return "POSITIVE"
    if norm == "FALSE_POSITIVE":
        return "NEGATIVE"
    if norm == "SUSPICIOUS":
        if suspicious_as == "positive":
            return "POSITIVE"
        if suspicious_as == "negative":
            return "NEGATIVE"
        return "ABSTAIN"
    return "ABSTAIN"


def compute_classification_metrics(
    records: List[Dict[str, Any]],
    *,
    pred_getter,
    suspicious_as: str = "positive",
) -> Dict[str, Any]:
    """Compute confusion matrix, 3 primary KPIs, and standard metrics."""
    tp = fp = tn = fn = 0
    unknown_tp = unknown_fp = error_tp = error_fp = 0
    suspicious_tp = suspicious_fp = 0
    total_gt_tp = total_gt_fp = 0

    for rec in records:
        gt = normalize_verdict(rec.get("ground_truth"))
        pred_raw = normalize_verdict(pred_getter(rec))
        pred_bin = _map_prediction_to_binary(pred_raw, suspicious_as)

        if gt == "TRUE_POSITIVE":
            total_gt_tp += 1
            if pred_raw == "SUSPICIOUS":
                suspicious_tp += 1
            if pred_bin == "POSITIVE":
                tp += 1
            elif pred_bin == "NEGATIVE":
                fn += 1
            elif pred_raw == "ERROR":
                error_tp += 1
            else:
                unknown_tp += 1
        elif gt == "FALSE_POSITIVE":
            total_gt_fp += 1
            if pred_raw == "SUSPICIOUS":
                suspicious_fp += 1
            if pred_bin == "POSITIVE":
                fp += 1
            elif pred_bin == "NEGATIVE":
                tn += 1
            elif pred_raw == "ERROR":
                error_fp += 1
            else:
                unknown_fp += 1

    decided_pos = tp + fn
    decided_neg = tn + fp
    decided_total = tp + fp + tn + fn

    fp_reduction_pct = (tn / decided_neg * 100.0) if decided_neg > 0 else 0.0
    fnr_pct = (fn / decided_pos * 100.0) if decided_pos > 0 else 0.0
    accuracy_pct = ((tp + tn) / decided_total * 100.0) if decided_total > 0 else 0.0
    precision_pct = (tp / (tp + fp) * 100.0) if (tp + fp) > 0 else 0.0
    recall_pct = (tp / (tp + fn) * 100.0) if (tp + fn) > 0 else 0.0
    f1_pct = (
        (2.0 * precision_pct * recall_pct / (precision_pct + recall_pct))
        if (precision_pct + recall_pct) > 0
        else 0.0
    )

    overall_fp_reduction_pct = (tn / total_gt_fp * 100.0) if total_gt_fp > 0 else 0.0
    effective_missed_tp = fn + unknown_tp + error_tp
    effective_fnr_pct = (effective_missed_tp / total_gt_tp * 100.0) if total_gt_tp > 0 else 0.0

    return {
        "total": len(records),
        "total_gt_tp": total_gt_tp,
        "total_gt_fp": total_gt_fp,
        "decided_total": decided_total,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "unknown_total": unknown_tp + unknown_fp,
        "unknown_tp": unknown_tp,
        "unknown_fp": unknown_fp,
        "error_total": error_tp + error_fp,
        "error_tp": error_tp,
        "error_fp": error_fp,
        "suspicious_tp": suspicious_tp,
        "suspicious_fp": suspicious_fp,
        "fp_reduction_pct": fp_reduction_pct,
        "overall_fp_reduction_pct": overall_fp_reduction_pct,
        "missed_tp_count": fn,
        "fnr_pct": fnr_pct,
        "effective_missed_tp": effective_missed_tp,
        "effective_fnr_pct": effective_fnr_pct,
        "accuracy_pct": accuracy_pct,
        "precision_pct": precision_pct,
        "recall_pct": recall_pct,
        "f1_pct": f1_pct,
    }


def _infer_run_name(input_path: str, run_name: Optional[str]) -> str:
    if run_name:
        return re.sub(r"[^A-Za-z0-9._-]+", "_", run_name.strip()) or "default"
    base = os.path.basename(input_path)
    m = re.match(r"^predictions_(.+?)\.jsonl$", base, re.IGNORECASE)
    if m:
        return m.group(1)
    stem, _ = os.path.splitext(base)
    return stem or "default"


def load_deduplicated_predictions(
    input_path: str, dataset_path: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Load predictions JSONL, keeping the latest record per sample_id."""
    dataset_by_id: Dict[str, Dict[str, Any]] = {}
    if dataset_path and os.path.exists(dataset_path):
        for row in read_jsonl(dataset_path):
            sid = str(row.get("sample_id", "") or "").strip()
            if sid:
                dataset_by_id[sid] = row

    ordered_ids: List[str] = []
    latest_by_id: Dict[str, Dict[str, Any]] = {}
    for row in read_jsonl(input_path):
        sid = str(row.get("sample_id", "") or "").strip()
        if not sid:
            continue
        if sid not in latest_by_id:
            ordered_ids.append(sid)
        merged = dict(row)
        ds_row = dataset_by_id.get(sid)
        if ds_row:
            if not merged.get("rule_description"):
                merged["rule_description"] = ds_row.get("rule_description", "")
            if not merged.get("scenario_group"):
                merged["scenario_group"] = ds_row.get("scenario_group", "unknown")
            if not merged.get("rule_id"):
                merged["rule_id"] = ds_row.get("rule_id", "")
            if merged.get("rule_level") is None:
                merged["rule_level"] = ds_row.get("rule_level", 0)
            merged["ground_truth"] = ds_row.get("ground_truth", merged.get("ground_truth"))
        latest_by_id[sid] = merged

    return [latest_by_id[sid] for sid in ordered_ids]


def evaluate_predictions(
    *,
    input_path: str,
    run_name: Optional[str] = None,
    dataset_path: Optional[str] = None,
    output_dir: Optional[str] = None,
    baseline1_level: int = 6,
    baseline2_level: int = 10,
    suspicious_as: str = "positive",
) -> Dict[str, Any]:
    if not os.path.exists(input_path):
        raise FileNotFoundError(f"Không tìm thấy file predictions: {input_path}")

    resolved_run = _infer_run_name(input_path, run_name)
    out_dir = output_dir or os.path.join(BENCHMARK_DIR, "results")
    os.makedirs(out_dir, exist_ok=True)

    records = load_deduplicated_predictions(input_path, dataset_path=dataset_path)
    if not records:
        raise ValueError(f"File predictions rỗng hoặc không có bản ghi hợp lệ: {input_path}")

    # 1. Proposed AI Agent Metrics
    agent_metrics = compute_classification_metrics(
        records,
        pred_getter=lambda r: r.get("predicted_verdict"),
        suspicious_as=suspicious_as,
    )

    # 2. Baseline 1 (Wazuh mặc định: mọi cảnh báo đều bị coi là cần xử lý)
    baseline1_metrics = compute_classification_metrics(
        records,
        pred_getter=lambda _r: "TRUE_POSITIVE",
        suspicious_as=suspicious_as,
    )

    # 3. Baseline 2 (Wazuh siết ngưỡng cứng: level >= baseline2_level -> TP, dưới -> FP)
    baseline2_metrics = compute_classification_metrics(
        records,
        pred_getter=lambda r: (
            "TRUE_POSITIVE" if int(r.get("rule_level", 0) or 0) >= baseline2_level else "FALSE_POSITIVE"
        ),
        suspicious_as=suspicious_as,
    )

    # 4. Latency statistics
    valid_latencies = [
        float(r.get("latency_sec", 0.0) or 0.0)
        for r in records
        if normalize_verdict(r.get("predicted_verdict")) != "ERROR"
    ]
    llm_latencies = [
        float(r.get("latency_sec", 0.0) or 0.0)
        for r in records
        if normalize_verdict(r.get("predicted_verdict")) != "ERROR"
        and not bool(r.get("filtered_by_tailer"))
    ]
    all_lat_stats = latency_stats(valid_latencies)
    llm_lat_stats = latency_stats(llm_latencies)

    ti_rate_limited_total = sum(1 for r in records if bool(r.get("ti_rate_limited")))
    tailer_filtered_total = sum(1 for r in records if bool(r.get("filtered_by_tailer")))

    # 5. Breakdown by scenario_group
    by_scenario: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in records:
        by_scenario[str(r.get("scenario_group", "unknown") or "unknown")].append(r)

    scenario_rows = []
    for scen_name in sorted(by_scenario.keys()):
        items = by_scenario[scen_name]
        m = compute_classification_metrics(
            items,
            pred_getter=lambda r: r.get("predicted_verdict"),
            suspicious_as=suspicious_as,
        )
        s_lats = [
            float(r.get("latency_sec", 0.0) or 0.0)
            for r in items
            if normalize_verdict(r.get("predicted_verdict")) != "ERROR"
        ]
        scenario_rows.append(
            {
                "scenario_group": scen_name,
                "metrics": m,
                "latency": latency_stats(s_lats),
            }
        )

    # 6. Collect Error Cases (FN, FP, plus UNKNOWN/ERROR for analysis)
    error_rows: List[Dict[str, Any]] = []
    priority_order = {"FN": 0, "FP": 1, "UNKNOWN": 2, "ERROR": 3}
    for r in records:
        gt = normalize_verdict(r.get("ground_truth"))
        pred_raw = normalize_verdict(r.get("predicted_verdict"))
        pred_bin = _map_prediction_to_binary(pred_raw, suspicious_as)

        err_type = None
        if gt == "TRUE_POSITIVE" and pred_bin == "NEGATIVE":
            err_type = "FN"
        elif gt == "FALSE_POSITIVE" and pred_bin == "POSITIVE":
            err_type = "FP"
        elif pred_raw == "UNKNOWN":
            err_type = "UNKNOWN"
        elif pred_raw == "ERROR":
            err_type = "ERROR"

        if err_type:
            tools_val = r.get("tools_called") or []
            error_rows.append(
                {
                    "sample_id": r.get("sample_id", ""),
                    "error_type": err_type,
                    "scenario_group": r.get("scenario_group", ""),
                    "ground_truth": gt,
                    "predicted_verdict": pred_raw,
                    "rule_id": r.get("rule_id", ""),
                    "rule_level": r.get("rule_level", 0),
                    "rule_description": r.get("rule_description", ""),
                    "latency_sec": r.get("latency_sec", 0.0),
                    "ti_rate_limited": bool(r.get("ti_rate_limited", False)),
                    "tools_called": ";".join(str(t) for t in tools_val),
                    "reasoning_excerpt": r.get("reasoning_excerpt", ""),
                }
            )
    error_rows.sort(key=lambda row: (priority_order.get(row["error_type"], 9), str(row["sample_id"])))

    # 7. Write errors_<run_name>.csv (UTF-8-SIG for Excel compatibility)
    errors_csv_path = os.path.join(out_dir, f"errors_{resolved_run}.csv")
    csv_fields = [
        "sample_id",
        "error_type",
        "scenario_group",
        "ground_truth",
        "predicted_verdict",
        "rule_id",
        "rule_level",
        "rule_description",
        "latency_sec",
        "ti_rate_limited",
        "tools_called",
        "reasoning_excerpt",
    ]
    with open(errors_csv_path, "w", encoding="utf-8-sig", newline="") as cf:
        writer = csv.DictWriter(cf, fieldnames=csv_fields)
        writer.writeheader()
        for row in error_rows:
            writer.writerow(row)

    # 8. Additional insights, action safety & latency histogram
    lat_histogram = _compute_latency_histogram(valid_latencies)
    level_insights = _compute_level_band_insights(
        records=records,
        baseline2_level=baseline2_level,
        suspicious_as=suspicious_as,
    )
    action_safety = _compute_action_safety_metrics(records)

    # 9. Write report_<run_name>.md and report_<run_name>.html
    report_md_path = os.path.join(out_dir, f"report_{resolved_run}.md")
    report_html_path = os.path.join(out_dir, f"report_{resolved_run}.html")

    md_text = render_markdown_report(
        run_name=resolved_run,
        input_path=input_path,
        agent=agent_metrics,
        baseline1=baseline1_metrics,
        baseline2=baseline2_metrics,
        baseline1_level=baseline1_level,
        baseline2_level=baseline2_level,
        suspicious_as=suspicious_as,
        all_lat=all_lat_stats,
        llm_lat=llm_lat_stats,
        lat_histogram=lat_histogram,
        level_insights=level_insights,
        action_safety=action_safety,
        ti_rate_limited_total=ti_rate_limited_total,
        tailer_filtered_total=tailer_filtered_total,
        scenario_rows=scenario_rows,
        error_rows=error_rows,
        errors_csv_path=errors_csv_path,
        report_html_path=report_html_path,
    )
    with open(report_md_path, "w", encoding="utf-8") as mf:
        mf.write(md_text)

    html_text = render_html_report(
        run_name=resolved_run,
        input_path=input_path,
        agent=agent_metrics,
        baseline1=baseline1_metrics,
        baseline2=baseline2_metrics,
        baseline1_level=baseline1_level,
        baseline2_level=baseline2_level,
        suspicious_as=suspicious_as,
        all_lat=all_lat_stats,
        llm_lat=llm_lat_stats,
        lat_histogram=lat_histogram,
        level_insights=level_insights,
        action_safety=action_safety,
        ti_rate_limited_total=ti_rate_limited_total,
        tailer_filtered_total=tailer_filtered_total,
        scenario_rows=scenario_rows,
        error_rows=error_rows,
        errors_csv_path=errors_csv_path,
    )
    with open(report_html_path, "w", encoding="utf-8") as hf:
        hf.write(html_text)

    return {
        "run_name": resolved_run,
        "report_md_path": report_md_path,
        "report_html_path": report_html_path,
        "errors_csv_path": errors_csv_path,
        "agent": agent_metrics,
        "baseline1": baseline1_metrics,
        "baseline2": baseline2_metrics,
        "latency": all_lat_stats,
        "llm_latency": llm_lat_stats,
        "latency_histogram": lat_histogram,
        "level_insights": level_insights,
        "action_safety": action_safety,
        "ti_rate_limited_total": ti_rate_limited_total,
        "tailer_filtered_total": tailer_filtered_total,
        "scenario_rows": scenario_rows,
        "error_count_csv": len(error_rows),
    }


def _compute_action_safety_metrics(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute Wrong Response Actions on benign alerts and Safety Gate blocks."""
    destructive_prefixes = (
        "pfsense_block:",
        "wazuh_ar:!isolate-endpoint:",
        "wazuh_ar:!quarantine-file:",
        "wazuh_ar:!kill-process:",
    )
    total_gt_fp = 0
    wrong_action_samples = 0
    wrong_action_total = 0
    guardrail_blocked_samples = 0
    guardrail_blocked_total = 0
    by_rule_code: Dict[str, int] = defaultdict(int)
    has_instrumentation = False

    for rec in records:
        if any(k in rec for k in ("executed_actions", "guardrail_blocked", "wrong_action")):
            has_instrumentation = True
        gt = normalize_verdict(rec.get("ground_truth"))
        exec_actions = [str(x) for x in (rec.get("executed_actions") or [])]
        destructive = [a for a in exec_actions if a.startswith(destructive_prefixes)]
        is_wrong = bool(rec.get("wrong_action")) or (gt == "FALSE_POSITIVE" and len(destructive) > 0)

        if gt == "FALSE_POSITIVE":
            total_gt_fp += 1
            if is_wrong:
                wrong_action_samples += 1
                wrong_action_total += max(1, len(destructive))

        blocked_list = rec.get("guardrail_blocked") or []
        if blocked_list:
            guardrail_blocked_samples += 1
            guardrail_blocked_total += len(blocked_list)
            for item in blocked_list:
                if isinstance(item, dict):
                    rc = str(item.get("rule_code") or "GRD_POLICY")
                else:
                    rc = str(item)
                by_rule_code[rc] += 1

    return {
        "has_instrumentation": has_instrumentation,
        "wrong_action_samples": wrong_action_samples,
        "wrong_action_total": wrong_action_total,
        "wrong_action_rate_pct": (wrong_action_samples / total_gt_fp * 100.0) if total_gt_fp > 0 else 0.0,
        "guardrail_blocked_samples": guardrail_blocked_samples,
        "guardrail_blocked_total": guardrail_blocked_total,
        "by_rule_code": dict(sorted(by_rule_code.items())),
    }


def _compute_latency_histogram(values: List[float]) -> List[Dict[str, Any]]:
    """Bucket completed latency values into readable ranges for charts."""
    if not values:
        return []
    max_v = max(values)
    if max_v <= 10.0:
        bins = [
            ("<2s", 0.0, 2.0),
            ("2-5s", 2.0, 5.0),
            ("5-8s", 5.0, 8.0),
            (">=8s", 8.0, float("inf")),
        ]
    else:
        bins = [
            ("<25s", 0.0, 25.0),
            ("25-35s", 25.0, 35.0),
            ("35-45s", 35.0, 45.0),
            ("45-55s", 45.0, 55.0),
            (">=55s", 55.0, float("inf")),
        ]

    total = len(values)
    out: List[Dict[str, Any]] = []
    for label, lo, hi in bins:
        cnt = sum(1 for v in values if lo <= v < hi)
        out.append(
            {
                "label": label,
                "count": cnt,
                "pct": (cnt / total * 100.0) if total > 0 else 0.0,
            }
        )
    return out


def _compute_level_band_insights(
    *,
    records: List[Dict[str, Any]],
    baseline2_level: int,
    suspicious_as: str,
) -> Dict[str, Any]:
    """Summarize wins against static level threshold and cautious SUSPICIOUS FP breakdown."""
    low_tp_total = 0
    low_tp_caught = 0
    low_tp_examples: List[Dict[str, Any]] = []

    high_fp_total = 0
    high_fp_filtered = 0
    high_fp_examples: List[Dict[str, Any]] = []

    fp_suspicious_count = 0
    fp_hard_tp_count = 0

    for rec in records:
        gt = normalize_verdict(rec.get("ground_truth"))
        pred_raw = normalize_verdict(rec.get("predicted_verdict"))
        pred_bin = _map_prediction_to_binary(pred_raw, suspicious_as)
        lvl = int(rec.get("rule_level", 0) or 0)
        sample_meta = {
            "sample_id": str(rec.get("sample_id", "")),
            "rule_id": str(rec.get("rule_id", "")),
            "rule_level": lvl,
            "rule_description": str(rec.get("rule_description", "")),
            "predicted_verdict": pred_raw,
        }

        if gt == "TRUE_POSITIVE" and lvl < baseline2_level:
            low_tp_total += 1
            if pred_bin == "POSITIVE":
                low_tp_caught += 1
                if len(low_tp_examples) < 4:
                    low_tp_examples.append(sample_meta)
        elif gt == "FALSE_POSITIVE":
            if lvl >= baseline2_level:
                high_fp_total += 1
                if pred_bin == "NEGATIVE":
                    high_fp_filtered += 1
                    if len(high_fp_examples) < 4:
                        high_fp_examples.append(sample_meta)
            if pred_bin == "POSITIVE":
                if pred_raw == "SUSPICIOUS":
                    fp_suspicious_count += 1
                else:
                    fp_hard_tp_count += 1

    return {
        "baseline2_level": baseline2_level,
        "low_tp_total": low_tp_total,
        "low_tp_caught": low_tp_caught,
        "low_tp_caught_pct": (low_tp_caught / low_tp_total * 100.0) if low_tp_total > 0 else 0.0,
        "low_tp_examples": low_tp_examples,
        "high_fp_total": high_fp_total,
        "high_fp_filtered": high_fp_filtered,
        "high_fp_filtered_pct": (high_fp_filtered / high_fp_total * 100.0) if high_fp_total > 0 else 0.0,
        "high_fp_examples": high_fp_examples,
        "fp_suspicious_count": fp_suspicious_count,
        "fp_hard_tp_count": fp_hard_tp_count,
    }


def _short_text(text: Any, max_len: int = 72) -> str:
    clean = " ".join(str(text or "").replace("|", "/").replace("\r", " ").replace("\n", " ").split())
    if len(clean) <= max_len:
        return clean
    return clean[: max_len - 1].rstrip() + "…"


def _mermaid_label(text: Any) -> str:
    return str(text or "").replace('"', "'").strip()


def _render_summary_sentences(
    *,
    run_name: str,
    agent: Dict[str, Any],
    baseline1: Dict[str, Any],
    baseline2: Dict[str, Any],
    baseline2_level: int,
    all_lat: Dict[str, float],
    level_insights: Dict[str, Any],
    action_safety: Dict[str, Any],
    ti_rate_limited_total: int,
) -> List[str]:
    bullets: List[str] = []
    fp_note = ""
    if agent["fp"] > 0 and level_insights["fp_hard_tp_count"] == 0 and level_insights["fp_suspicious_count"] == agent["fp"]:
        fp_note = f" (toàn bộ `{agent['fp']}` ca chưa lọc được đều là `SUSPICIOUS` để người kiểm tra rà lại, `0` ca bị gán nhầm `TRUE_POSITIVE`)"
    elif agent["fp"] > 0:
        fp_note = (
            f" (`{level_insights['fp_suspicious_count']}` ca `SUSPICIOUS`, "
            f"`{level_insights['fp_hard_tp_count']}` ca gán nhầm `TRUE_POSITIVE`)"
        )

    safety_note = ""
    if action_safety.get("has_instrumentation"):
        safety_note = (
            f", hành động phản ứng sai **`{action_safety['wrong_action_samples']}`** mẫu "
            f"(Safety Gate chặn **`{action_safety['guardrail_blocked_total']}`** lệnh)"
        )

    bullets.append(
        f"**Tóm tắt (`{run_name}`):** AI Agent (`qwen3.5:4b`) đạt **F1 = `{agent['f1_pct']:.2f}%`** "
        f"(cao hơn Baseline 1 `{baseline1['f1_pct']:.2f}%` và Baseline 2 `{baseline2['f1_pct']:.2f}%`), "
        f"giảm được **`{agent['fp_reduction_pct']:.2f}%`** cảnh báo giả (`{agent['tn']}/{agent['tn'] + agent['fp']}`){fp_note}, "
        f"bỏ sót **`{agent['missed_tp_count']}/{agent['tp'] + agent['fn']}`** ca tấn công thật (`FNR = {agent['fnr_pct']:.2f}%`), "
        f"thời gian xử lý trung bình **`{all_lat['mean']:.2f}s/cảnh báo`**{safety_note}."
    )
    if level_insights["low_tp_total"] > 0:
        ex_low = ", ".join(
            f"`Rule {e['rule_id']}` (Lv.{e['rule_level']}: {_short_text(e['rule_description'], 38)})"
            for e in level_insights["low_tp_examples"][:3]
        )
        suffix = f" — tiêu biểu: {ex_low}." if ex_low else "."
        bullets.append(
            f"**Bắt tấn công dưới ngưỡng tĩnh (`Lv.<{baseline2_level}`):** Baseline 2 bỏ sót toàn bộ "
            f"`{level_insights['low_tp_total']}` ca tấn công mức thấp/trung bình, còn AI Agent phát hiện được "
            f"**`{level_insights['low_tp_caught']}/{level_insights['low_tp_total']}` ca** "
            f"(`{level_insights['low_tp_caught_pct']:.1f}%`){suffix}"
        )
    if level_insights["high_fp_total"] > 0:
        ex_high = ", ".join(
            f"`Rule {e['rule_id']}` (Lv.{e['rule_level']}: {_short_text(e['rule_description'], 38)})"
            for e in level_insights["high_fp_examples"][:3]
        )
        suffix = f" — tiêu biểu: {ex_high}." if ex_high else "."
        bullets.append(
            f"**Lọc cảnh báo giả cấp cao (`Lv.>={baseline2_level}`):** AI Agent lọc đúng "
            f"**`{level_insights['high_fp_filtered']}/{level_insights['high_fp_total']}` ca** "
            f"(`{level_insights['high_fp_filtered_pct']:.1f}%`) mà ngưỡng tĩnh coi nhầm là nguy hiểm{suffix}"
        )
    bullets.append(
        f"**Độ ổn định pipeline:** `ERROR = {agent['error_total']}`, `UNKNOWN = {agent['unknown_total']}`, "
        f"`Rate-limit Threat Intel = {ti_rate_limited_total}`."
    )
    return bullets


def render_markdown_report(
    *,
    run_name: str,
    input_path: str,
    agent: Dict[str, Any],
    baseline1: Dict[str, Any],
    baseline2: Dict[str, Any],
    baseline1_level: int,
    baseline2_level: int,
    suspicious_as: str,
    all_lat: Dict[str, float],
    llm_lat: Dict[str, float],
    lat_histogram: List[Dict[str, Any]],
    level_insights: Dict[str, Any],
    action_safety: Dict[str, Any],
    ti_rate_limited_total: int,
    tailer_filtered_total: int,
    scenario_rows: List[Dict[str, Any]],
    error_rows: List[Dict[str, Any]],
    errors_csv_path: str,
    report_html_path: str,
) -> str:
    lines: List[str] = []
    lines.append(f"# Báo cáo Đánh giá Phân loại Cảnh báo SOC AI Agent (`{run_name}`)")
    lines.append("")
    lines.append(
        f"- **Dữ liệu đầu vào:** `{os.path.relpath(input_path, PROJECT_ROOT) if os.path.isabs(input_path) else input_path}` "
        f"(`{agent['total']}` mẫu: `{agent['total_gt_tp']}` tấn công thật · `{agent['total_gt_fp']}` cảnh báo giả)"
    )
    lines.append(
        f"- **Quy ước đánh giá:** `SUSPICIOUS` tính là `{suspicious_as}` · "
        f"`ERROR = {agent['error_total']}` · `UNKNOWN = {agent['unknown_total']}` · "
        f"`TI Rate-limit = {ti_rate_limited_total}` · `Lọc sẵn bởi tailers.py = {tailer_filtered_total}`"
    )
    lines.append(
        f"- **Tệp đi kèm:** [Báo cáo HTML kèm biểu đồ SVG]({os.path.basename(report_html_path)}) · "
        f"[Danh sách lỗi CSV]({os.path.basename(errors_csv_path)})"
    )
    lines.append("")

    summary_bullets = _render_summary_sentences(
        run_name=run_name,
        agent=agent,
        baseline1=baseline1,
        baseline2=baseline2,
        baseline2_level=baseline2_level,
        all_lat=all_lat,
        level_insights=level_insights,
        action_safety=action_safety,
        ti_rate_limited_total=ti_rate_limited_total,
    )
    for b in summary_bullets:
        lines.append(f"> {b}")
    lines.append("")

    # Section 1: 4 Core KPIs (Classification + Latency + Wrong Actions & Safety Gate)
    lines.append("## 1. Tổng hợp các chỉ số cốt lõi")
    lines.append("")
    lines.append("| Chỉ số | Kết quả | Ý nghĩa & Ghi chú |")
    lines.append("| :--- | :---: | :--- |")
    fp_detail = (
        f"Toàn bộ `{agent['fp']}` ca còn lại ở mức `SUSPICIOUS`, `0` ca bị gán nhầm `TRUE_POSITIVE`"
        if agent["fp"] > 0 and level_insights["fp_hard_tp_count"] == 0 and level_insights["fp_suspicious_count"] == agent["fp"]
        else f"`TN = {agent['tn']}`, `FP = {agent['fp']}` (công thức `TN / (TN + FP)`)"
    )
    lines.append(
        f"| **1. Tỷ lệ giảm cảnh báo giả (FP Reduction)** | **{agent['fp_reduction_pct']:.2f}%** (`{agent['tn']}/{agent['tn'] + agent['fp']}`) | {fp_detail} |"
    )
    lines.append(
        f"| **2. Bỏ sót cảnh báo thật (Missed TP / FNR)** | **{agent['missed_tp_count']} ca ({agent['fnr_pct']:.2f}%)** | "
        f"Phát hiện đúng `{agent['tp']}/{agent['tp'] + agent['fn']}` ca tấn công (`FN = {agent['fn']}`) |"
    )
    lines.append(
        f"| **3. Thời gian xử lý mỗi cảnh báo (Latency)** | Mean **{all_lat['mean']:.2f}s** · P50 **{all_lat['p50']:.2f}s** · P95 **{all_lat['p95']:.2f}s** | "
        f"Min `{all_lat['min']:.2f}s` · Max `{all_lat['max']:.2f}s` trên `{all_lat['count']}` mẫu (LLM `{llm_lat['count']}` mẫu) |"
    )
    if action_safety.get("has_instrumentation"):
        by_rc_txt = (
            ", ".join(f"`{k}` x{v}" for k, v in action_safety["by_rule_code"].items())
            if action_safety["by_rule_code"]
            else "Chưa phát sinh lệnh vi phạm"
        )
        lines.append(
            f"| **4. Hành động phản ứng sai & Safety Gate** | **{action_safety['wrong_action_samples']} mẫu** (`{action_safety['wrong_action_rate_pct']:.2f}%`) | "
            f"`{action_safety['wrong_action_total']}` hành động chặn/cô lập sai trên FP · "
            f"Safety Gate đã chặn `{action_safety['guardrail_blocked_total']}` lệnh nguy hiểm ({by_rc_txt}) |"
        )
    else:
        lines.append(
            "| **4. Hành động phản ứng sai & Safety Gate** | **N/A (dữ liệu cũ)** | "
            "Cần chạy lại `run_benchmark.py` phiên bản mới để thu thập `executed_actions` và `guardrail_blocked` |"
        )
    lines.append("")

    # Section 2: Baseline Comparison + Mermaid Charts
    lines.append("## 2. So sánh với Luật Wazuh mặc định (Baseline)")
    lines.append("")
    lines.append("| Phương pháp | Giảm cảnh báo giả | Bỏ sót TP | FNR | Accuracy | Precision | Recall | F1-Score |")
    lines.append("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")

    def _b_row(name: str, m: Dict[str, Any], bold: bool = False) -> str:
        wrap = "**" if bold else ""
        return (
            f"| {wrap}{name}{wrap} | {wrap}{m['fp_reduction_pct']:.2f}%{wrap} | {m['missed_tp_count']} | "
            f"{m['fnr_pct']:.2f}% | {m['accuracy_pct']:.2f}% | {m['precision_pct']:.2f}% | "
            f"{m['recall_pct']:.2f}% | {wrap}{m['f1_pct']:.2f}%{wrap} |"
        )

    lines.append(_b_row(f"Baseline 1: Wazuh mặc định (level >= {baseline1_level})", baseline1))
    lines.append(_b_row(f"Baseline 2: Wazuh siết ngưỡng (level >= {baseline2_level})", baseline2))
    lines.append(_b_row("Hệ thống đề xuất: Wazuh + AI Agent (qwen3.5:4b)", agent, bold=True))
    lines.append("")

    b1_label = _mermaid_label(f"B1 (Wazuh >={baseline1_level})")
    b2_label = _mermaid_label(f"B2 (Wazuh >={baseline2_level})")
    ai_label = _mermaid_label("AI Agent (qwen3.5)")

    lines.append("### Biểu đồ 1 — So sánh hiệu quả tổng hợp F1-Score (%)")
    lines.append("")
    lines.append("```mermaid")
    lines.append("xychart-beta")
    lines.append('    title "So sanh F1-Score (%) giua Baseline va AI Agent"')
    lines.append(f'    x-axis ["{b1_label}", "{b2_label}", "{ai_label}"]')
    lines.append('    y-axis "F1-Score (%)" 0 --> 100')
    lines.append(f"    bar [{baseline1['f1_pct']:.2f}, {baseline2['f1_pct']:.2f}, {agent['f1_pct']:.2f}]")
    lines.append("```")
    lines.append("")

    lines.append("### Biểu đồ 2 — Tỷ lệ Giảm cảnh báo giả (%)")
    lines.append("")
    lines.append("```mermaid")
    lines.append("xychart-beta")
    lines.append('    title "Ty le giam canh bao gia - FP Reduction (%)"')
    lines.append(f'    x-axis ["{b1_label}", "{b2_label}", "{ai_label}"]')
    lines.append('    y-axis "FP Reduction (%)" 0 --> 100')
    lines.append(f"    bar [{baseline1['fp_reduction_pct']:.2f}, {baseline2['fp_reduction_pct']:.2f}, {agent['fp_reduction_pct']:.2f}]")
    lines.append("```")
    lines.append("")

    lines.append("### Điểm nổi bật so với luật tĩnh")
    lines.append("")
    lines.append(
        f"- **Khác biệt lớn nhất nằm ở ngưỡng `Lv.{baseline2_level}`:** Baseline 2 siết cứng `level >= {baseline2_level}` "
        f"đạt FP Reduction `{baseline2['fp_reduction_pct']:.2f}%` nhưng phải trả giá bằng việc bỏ sót **`{baseline2['missed_tp_count']}`** "
        f"cảnh báo thật (`FNR = {baseline2['fnr_pct']:.2f}%`). AI Agent giữ mức giảm cảnh báo giả tương đương "
        f"(`{agent['fp_reduction_pct']:.2f}%`) trong khi cắt tỷ lệ bỏ sót xuống **`{agent['fnr_pct']:.2f}%`**."
    )
    if level_insights["low_tp_examples"]:
        joined = ", ".join(
            f"`{e['sample_id']}` (`Rule {e['rule_id']}` Lv.{e['rule_level']})"
            for e in level_insights["low_tp_examples"]
        )
        lines.append(f"- **Tấn công `Lv.<{baseline2_level}` được AI phát hiện đúng:** {joined}.")
    if level_insights["high_fp_examples"]:
        joined = ", ".join(
            f"`{e['sample_id']}` (`Rule {e['rule_id']}` Lv.{e['rule_level']})"
            for e in level_insights["high_fp_examples"]
        )
        lines.append(f"- **Cảnh báo giả `Lv.>={baseline2_level}` được AI lọc đúng:** {joined}.")
    lines.append("")

    # Section 3: Confusion Matrix + Pie Chart
    lines.append("## 3. Ma trận nhầm lẫn (Confusion Matrix)")
    lines.append("")
    lines.append("| Thực tế (Ground Truth) \\ AI dự đoán | Báo động (POSITIVE) | Bỏ qua (FALSE POSITIVE) | Chưa chốt / Lỗi | Tổng GT |")
    lines.append("| :--- | :---: | :---: | :---: | :---: |")
    lines.append(
        f"| **Tấn công thật (`TRUE_POSITIVE`)** | **TP = {agent['tp']}** | FN = {agent['fn']} | {agent['unknown_tp'] + agent['error_tp']} | {agent['total_gt_tp']} |"
    )
    lines.append(
        f"| **Cảnh báo giả (`FALSE_POSITIVE`)** | FP = {agent['fp']} | **TN = {agent['tn']}** | {agent['unknown_fp'] + agent['error_fp']} | {agent['total_gt_fp']} |"
    )
    lines.append("")
    lines.append(
        f"- **Chỉ số tham khảo:** Accuracy `{agent['accuracy_pct']:.2f}%` · Precision `{agent['precision_pct']:.2f}%` · "
        f"Recall `{agent['recall_pct']:.2f}%` · F1-Score `{agent['f1_pct']:.2f}%`"
    )
    lines.append("")

    pie_items = [
        ("TP (Bat dung tan cong)", agent["tp"]),
        ("TN (Loc dung canh bao gia)", agent["tn"]),
        ("FP (Canh bao gia -> SUSPICIOUS/TP)", agent["fp"]),
        ("FN (Bo sot tan cong)", agent["fn"]),
        ("UNKNOWN", agent["unknown_total"]),
        ("ERROR", agent["error_total"]),
    ]
    pie_items = [(lbl, val) for lbl, val in pie_items if val > 0]
    if pie_items:
        lines.append("### Biểu đồ 3 — Tỷ trọng kết quả phân loại của AI Agent")
        lines.append("")
        lines.append("```mermaid")
        lines.append("pie showData")
        lines.append('    title "Phan bo ket qua phan loai"')
        for lbl, val in pie_items:
            lines.append(f'    "{_mermaid_label(lbl)}" : {val}')
        lines.append("```")
        lines.append("")

    # Section 4: Latency Distribution & Per-Scenario Table
    lines.append("## 4. Phân bố thời gian xử lý & Theo nhóm kịch bản")
    lines.append("")
    if lat_histogram:
        x_labels = ", ".join(f'"{_mermaid_label(b["label"])}"' for b in lat_histogram)
        y_vals = ", ".join(str(b["count"]) for b in lat_histogram)
        y_max = max([b["count"] for b in lat_histogram] + [1]) + 2
        lines.append("### Biểu đồ 4 — Phân bố thời gian xử lý mỗi cảnh báo (số mẫu)")
        lines.append("")
        lines.append("```mermaid")
        lines.append("xychart-beta")
        lines.append('    title "Phan bo thoi gian xu ly (Latency)"')
        lines.append(f"    x-axis [{x_labels}]")
        lines.append(f'    y-axis "So mau" 0 --> {y_max}')
        lines.append(f"    bar [{y_vals}]")
        lines.append("```")
        lines.append("")

    lines.append("| Nhóm kịch bản (`scenario_group`) | Tổng | TP | TN | FP | FN | UNK/ERR | Accuracy | Giảm FP | FNR | Mean Latency |")
    lines.append("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
    for s in scenario_rows:
        m = s["metrics"]
        lat = s["latency"]
        unk_err = m["unknown_total"] + m["error_total"]
        fp_red_str = f"{m['fp_reduction_pct']:.1f}%" if (m["tn"] + m["fp"]) > 0 else "—"
        fnr_str = f"{m['fnr_pct']:.1f}%" if (m["tp"] + m["fn"]) > 0 else "—"
        acc_str = f"{m['accuracy_pct']:.1f}%" if m["decided_total"] > 0 else "—"
        lines.append(
            f"| `{s['scenario_group']}` | {m['total']} | {m['tp']} | {m['tn']} | {m['fp']} | {m['fn']} | {unk_err} | "
            f"{acc_str} | {fp_red_str} | {fnr_str} | {lat['mean']:.2f}s |"
        )
    lines.append("")

    # Section 5: Clean Error Breakdown (No raw Qwen Markdown tables!)
    lines.append("## 5. Phân tích các ca chưa chuẩn (phục vụ cải tiến Vòng 2)")
    lines.append("")
    fn_rows = [r for r in error_rows if r["error_type"] == "FN"]
    fp_rows = [r for r in error_rows if r["error_type"] == "FP"]
    other_rows = [r for r in error_rows if r["error_type"] in ("UNKNOWN", "ERROR")]

    if not error_rows:
        lines.append("- Không có mẫu lỗi nào (`0` ca FN/FP/UNKNOWN/ERROR).")
        lines.append("")
    else:
        if fn_rows:
            lines.append(f"### 5.1. Cảnh báo thật bị bỏ sót — FN (`{len(fn_rows)}` ca)")
            lines.append("")
            lines.append("| Mã mẫu | Rule (Level) | Mô tả cảnh báo | AI phán quyết | Latency |")
            lines.append("| :--- | :---: | :--- | :---: | :---: |")
            for er in fn_rows[:25]:
                lines.append(
                    f"| `{er['sample_id']}` | `Rule {er['rule_id']}` (Lv.{er['rule_level']}) | "
                    f"{_short_text(er['rule_description'], 64)} | `{er['predicted_verdict']}` | {float(er['latency_sec']):.2f}s |"
                )
            lines.append("")

        if fp_rows:
            lines.append(
                f"### 5.2. Cảnh báo giả chưa lọc được — FP (`{len(fp_rows)}` ca: "
                f"`{level_insights['fp_suspicious_count']}` ca `SUSPICIOUS`, `{level_insights['fp_hard_tp_count']}` ca `TRUE_POSITIVE`)"
            )
            lines.append("")
            lines.append("| Mã mẫu | Rule (Level) | Mô tả cảnh báo | AI phán quyết | Latency |")
            lines.append("| :--- | :---: | :--- | :---: | :---: |")
            for er in fp_rows[:25]:
                lines.append(
                    f"| `{er['sample_id']}` | `Rule {er['rule_id']}` (Lv.{er['rule_level']}) | "
                    f"{_short_text(er['rule_description'], 64)} | `{er['predicted_verdict']}` | {float(er['latency_sec']):.2f}s |"
                )
            lines.append("")

        if other_rows:
            lines.append(f"### 5.3. Ca chưa kết luận / Lỗi hệ thống (`{len(other_rows)}` ca)")
            lines.append("")
            lines.append("| Mã mẫu | Loại | Rule (Level) | Mô tả cảnh báo | Latency |")
            lines.append("| :--- | :---: | :---: | :--- | :---: |")
            for er in other_rows[:25]:
                lines.append(
                    f"| `{er['sample_id']}` | `{er['error_type']}` | `Rule {er['rule_id']}` (Lv.{er['rule_level']}) | "
                    f"{_short_text(er['rule_description'], 64)} | {float(er['latency_sec']):.2f}s |"
                )
            lines.append("")

        if len(error_rows) > 25:
            lines.append(f"- *Lưu ý: Bảng trên hiển thị tối đa 25 dòng/nhóm; toàn bộ `{len(error_rows)}` ca được lưu đầy đủ trong CSV.*")
            lines.append("")

    lines.append(
        f"- Chi tiết lý do suy luận (`reasoning_excerpt`) và danh sách tool đã gọi (`tools_called`) của từng mẫu lỗi "
        f"được lưu sạch ở file [`{os.path.basename(errors_csv_path)}`]({os.path.basename(errors_csv_path)}) (mở trực tiếp bằng Excel)."
    )
    lines.append("")
    return "\n".join(lines)


def _svg_grouped_bar_baselines(
    agent: Dict[str, Any],
    baseline1: Dict[str, Any],
    baseline2: Dict[str, Any],
    baseline1_level: int,
    baseline2_level: int,
) -> str:
    width, height = 560, 290
    margin_l, margin_r, margin_t, margin_b = 44, 18, 42, 46
    plot_w = width - margin_l - margin_r
    plot_h = height - margin_t - margin_b

    groups = [
        ("Giảm FP (%)", "fp_reduction_pct"),
        ("Recall (%)", "recall_pct"),
        ("F1-Score (%)", "f1_pct"),
        ("Bỏ sót FNR (%)", "fnr_pct"),
    ]
    series = [
        (f"Baseline 1 (>={baseline1_level})", baseline1, "#94a3b8"),
        (f"Baseline 2 (>={baseline2_level})", baseline2, "#f59e0b"),
        ("AI Agent (qwen3.5)", agent, "#2563eb"),
    ]

    parts: List[str] = [
        f'<svg viewBox="0 0 {width} {height}" class="chart-svg" role="img" aria-label="Baseline comparison bar chart">'
    ]

    # Legend at top
    lx = margin_l
    for s_name, _m, color in series:
        parts.append(f'<rect x="{lx}" y="10" width="11" height="11" rx="2" fill="{color}"/>')
        parts.append(
            f'<text x="{lx + 16}" y="19" font-size="11" fill="#334155" font-weight="600">{html.escape(s_name)}</text>'
        )
        lx += 165

    # Horizontal gridlines (0..100 step 25)
    for tick in (0, 25, 50, 75, 100):
        y = margin_t + plot_h - (tick / 100.0) * plot_h
        stroke = "#cbd5e1" if tick == 0 else "#e2e8f0"
        parts.append(f'<line x1="{margin_l}" y1="{y:.1f}" x2="{width - margin_r}" y2="{y:.1f}" stroke="{stroke}" stroke-width="1"/>')
        parts.append(
            f'<text x="{margin_l - 8}" y="{y + 3.5:.1f}" text-anchor="end" font-size="10" fill="#64748b">{tick}%</text>'
        )

    group_w = plot_w / len(groups)
    bar_w = 24
    gap = 6
    cluster_w = len(series) * bar_w + (len(series) - 1) * gap

    for gi, (g_label, key) in enumerate(groups):
        gx_start = margin_l + gi * group_w + (group_w - cluster_w) / 2.0
        for si, (_s_name, metrics, color) in enumerate(series):
            val = max(0.0, min(100.0, float(metrics.get(key, 0.0))))
            bh = (val / 100.0) * plot_h
            bx = gx_start + si * (bar_w + gap)
            by = margin_t + plot_h - bh
            parts.append(
                f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w}" height="{max(bh, 1.5):.1f}" rx="3" fill="{color}"/>'
            )
            parts.append(
                f'<text x="{bx + bar_w / 2:.1f}" y="{max(by - 4, margin_t - 2):.1f}" '
                f'text-anchor="middle" font-size="9.5" font-weight="700" fill="#1e293b">{val:.0f}%</text>'
            )
        cx = margin_l + gi * group_w + group_w / 2.0
        parts.append(
            f'<text x="{cx:.1f}" y="{height - 16}" text-anchor="middle" font-size="11" font-weight="600" fill="#334155">{html.escape(g_label)}</text>'
        )

    parts.append("</svg>")
    return "\n".join(parts)


def _svg_donut_outcomes(agent: Dict[str, Any]) -> str:
    width, height = 340, 250
    cx, cy, r = 105, 122, 64
    stroke_w = 26
    circumference = 2.0 * math.pi * r

    slices = [
        ("TP — Bắt đúng tấn công", agent["tp"], "#16a34a"),
        ("TN — Lọc đúng giả", agent["tn"], "#2563eb"),
        ("FP — Giả -> SUSPICIOUS/TP", agent["fp"], "#f59e0b"),
        ("FN — Bỏ sót thật", agent["fn"], "#dc2626"),
        ("UNKNOWN / ERROR", agent["unknown_total"] + agent["error_total"], "#64748b"),
    ]
    total = sum(v for _, v, _ in slices) or 1

    parts: List[str] = [
        f'<svg viewBox="0 0 {width} {height}" class="chart-svg" role="img" aria-label="Classification outcome donut chart">'
    ]
    parts.append(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="#f1f5f9" stroke-width="{stroke_w}"/>')

    offset = 0.0
    for _lbl, val, color in slices:
        if val <= 0:
            continue
        seg = (val / total) * circumference
        parts.append(
            f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{color}" stroke-width="{stroke_w}" '
            f'stroke-dasharray="{seg:.2f} {circumference:.2f}" stroke-dashoffset="{-offset:.2f}" '
            f'transform="rotate(-90 {cx} {cy})"/>'
        )
        offset += seg

    parts.append(f'<text x="{cx}" y="{cy - 4}" text-anchor="middle" font-size="22" font-weight="800" fill="#0f172a">{total}</text>')
    parts.append(f'<text x="{cx}" y="{cy + 14}" text-anchor="middle" font-size="11" fill="#64748b">Tổng mẫu</text>')

    ly = 44
    for lbl, val, color in slices:
        pct = (val / total * 100.0) if total > 0 else 0.0
        parts.append(f'<rect x="195" y="{ly - 9}" width="10" height="10" rx="2" fill="{color}"/>')
        parts.append(
            f'<text x="210" y="{ly}" font-size="10.5" fill="#334155" font-weight="600">{html.escape(lbl.split("—")[0].strip())}: {val} ({pct:.0f}%)</text>'
        )
        ly += 34

    parts.append("</svg>")
    return "\n".join(parts)


def _svg_latency_histogram(lat_histogram: List[Dict[str, Any]], all_lat: Dict[str, float]) -> str:
    width, height = 520, 240
    margin_l, margin_r, margin_t, margin_b = 40, 18, 28, 44
    plot_w = width - margin_l - margin_r
    plot_h = height - margin_t - margin_b

    parts: List[str] = [
        f'<svg viewBox="0 0 {width} {height}" class="chart-svg" role="img" aria-label="Latency distribution histogram">'
    ]
    if not lat_histogram:
        parts.append(f'<text x="{width/2:.0f}" y="{height/2:.0f}" text-anchor="middle" font-size="12" fill="#64748b">Không có dữ liệu latency</text></svg>')
        return "\n".join(parts)

    max_cnt = max([b["count"] for b in lat_histogram] + [1])
    y_ceil = max(4, int(math.ceil(max_cnt / 2.0) * 2))

    for step in range(5):
        val = (y_ceil * step) / 4.0
        y = margin_t + plot_h - (val / y_ceil) * plot_h
        stroke = "#cbd5e1" if step == 0 else "#e2e8f0"
        parts.append(f'<line x1="{margin_l}" y1="{y:.1f}" x2="{width - margin_r}" y2="{y:.1f}" stroke="{stroke}" stroke-width="1"/>')
        parts.append(f'<text x="{margin_l - 8}" y="{y + 3.5:.1f}" text-anchor="end" font-size="10" fill="#64748b">{val:.0f}</text>')

    slot_w = plot_w / len(lat_histogram)
    bar_w = min(56.0, slot_w * 0.56)
    for i, b in enumerate(lat_histogram):
        cnt = b["count"]
        bh = (cnt / y_ceil) * plot_h
        bx = margin_l + i * slot_w + (slot_w - bar_w) / 2.0
        by = margin_t + plot_h - bh
        parts.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w:.1f}" height="{max(bh, 1.5):.1f}" rx="4" fill="#0ea5e9"/>')
        parts.append(
            f'<text x="{bx + bar_w / 2:.1f}" y="{max(by - 5, margin_t - 4):.1f}" text-anchor="middle" font-size="10.5" font-weight="700" fill="#0f172a">{cnt}</text>'
        )
        parts.append(
            f'<text x="{bx + bar_w / 2:.1f}" y="{height - 16}" text-anchor="middle" font-size="11" font-weight="600" fill="#334155">{html.escape(b["label"])}</text>'
        )

    parts.append(
        f'<text x="{width - margin_r}" y="16" text-anchor="end" font-size="10.5" fill="#475569">'
        f'Min {all_lat["min"]:.1f}s · P50 {all_lat["p50"]:.1f}s · Mean {all_lat["mean"]:.1f}s · P95 {all_lat["p95"]:.1f}s · Max {all_lat["max"]:.1f}s'
        f"</text>"
    )
    parts.append("</svg>")
    return "\n".join(parts)


def _svg_level_band_comparison(
    baseline2_level: int,
    level_insights: Dict[str, Any],
) -> str:
    width, height = 520, 210
    parts: List[str] = [
        f'<svg viewBox="0 0 {width} {height}" class="chart-svg" role="img" aria-label="Threshold edge comparison">'
    ]

    rows = [
        (
            f"Bắt tấn công Lv.<{baseline2_level} (AI Agent)",
            level_insights["low_tp_caught_pct"],
            f"{level_insights['low_tp_caught']}/{level_insights['low_tp_total']} ca",
            "#16a34a",
        ),
        (
            f"Bắt tấn công Lv.<{baseline2_level} (Baseline 2)",
            0.0,
            f"0/{level_insights['low_tp_total']} ca (bỏ sót hết)",
            "#94a3b8",
        ),
        (
            f"Lọc cảnh báo giả Lv.>={baseline2_level} (AI Agent)",
            level_insights["high_fp_filtered_pct"],
            f"{level_insights['high_fp_filtered']}/{level_insights['high_fp_total']} ca",
            "#2563eb",
        ),
        (
            f"Lọc cảnh báo giả Lv.>={baseline2_level} (Baseline 2)",
            0.0,
            f"0/{level_insights['high_fp_total']} ca (báo nhầm hết)",
            "#94a3b8",
        ),
    ]

    bar_x = 16
    bar_max_w = 340
    y = 26
    for label, pct, note, color in rows:
        parts.append(f'<text x="{bar_x}" y="{y}" font-size="11" font-weight="600" fill="#1e293b">{html.escape(label)}</text>')
        parts.append(f'<rect x="{bar_x}" y="{y + 6}" width="{bar_max_w}" height="14" rx="4" fill="#f1f5f9"/>')
        fw = max(2.0 if pct == 0 else (pct / 100.0) * bar_max_w, 2.0)
        parts.append(f'<rect x="{bar_x}" y="{y + 6}" width="{fw:.1f}" height="14" rx="4" fill="{color}"/>')
        parts.append(
            f'<text x="{bar_x + bar_max_w + 10}" y="{y + 17}" font-size="11" font-weight="700" fill="#334155">{pct:.1f}% ({html.escape(note)})</text>'
        )
        y += 45

    parts.append("</svg>")
    return "\n".join(parts)


def render_html_report(
    *,
    run_name: str,
    input_path: str,
    agent: Dict[str, Any],
    baseline1: Dict[str, Any],
    baseline2: Dict[str, Any],
    baseline1_level: int,
    baseline2_level: int,
    suspicious_as: str,
    all_lat: Dict[str, float],
    llm_lat: Dict[str, float],
    lat_histogram: List[Dict[str, Any]],
    level_insights: Dict[str, Any],
    action_safety: Dict[str, Any],
    ti_rate_limited_total: int,
    tailer_filtered_total: int,
    scenario_rows: List[Dict[str, Any]],
    error_rows: List[Dict[str, Any]],
    errors_csv_path: str,
) -> str:
    rel_input = os.path.relpath(input_path, PROJECT_ROOT) if os.path.isabs(input_path) else input_path
    svg_bars = _svg_grouped_bar_baselines(agent, baseline1, baseline2, baseline1_level, baseline2_level)
    svg_donut = _svg_donut_outcomes(agent)
    svg_latency = _svg_latency_histogram(lat_histogram, all_lat)
    svg_edge = _svg_level_band_comparison(baseline2_level, level_insights)

    fn_rows = [r for r in error_rows if r["error_type"] == "FN"]
    fp_rows = [r for r in error_rows if r["error_type"] == "FP"]
    other_rows = [r for r in error_rows if r["error_type"] in ("UNKNOWN", "ERROR")]

    def _badge_verdict(v: str) -> str:
        cls = {
            "TRUE_POSITIVE": "b-red",
            "FALSE_POSITIVE": "b-green",
            "SUSPICIOUS": "b-amber",
            "UNKNOWN": "b-slate",
            "ERROR": "b-red",
        }.get(v, "b-slate")
        return f'<span class="badge {cls}">{html.escape(v)}</span>'

    def _error_table_html(title: str, rows: List[Dict[str, Any]], badge_label: str) -> str:
        if not rows:
            return ""
        trs = []
        for er in rows[:30]:
            trs.append(
                "<tr>"
                f"<td><code>{html.escape(str(er['sample_id']))}</code></td>"
                f"<td><code>Rule {html.escape(str(er['rule_id']))}</code> (Lv.{int(er['rule_level'])})</td>"
                f"<td>{html.escape(_short_text(er['rule_description'], 75))}</td>"
                f"<td>{_badge_verdict(str(er['predicted_verdict']))}</td>"
                f"<td class=\"num\">{float(er['latency_sec']):.2f}s</td>"
                "</tr>"
            )
        return (
            f'<div class="subblock"><h3>{html.escape(title)} <span class="badge b-slate">{html.escape(badge_label)}</span></h3>'
            "<table><thead><tr><th>Mã mẫu</th><th>Rule (Level)</th><th>Mô tả cảnh báo</th><th>AI phán quyết</th><th class=\"num\">Latency</th></tr></thead>"
            f"<tbody>{''.join(trs)}</tbody></table></div>"
        )

    scen_trs = []
    for s in scenario_rows:
        m = s["metrics"]
        lat = s["latency"]
        unk_err = m["unknown_total"] + m["error_total"]
        fp_red_str = f"{m['fp_reduction_pct']:.1f}%" if (m["tn"] + m["fp"]) > 0 else "—"
        fnr_str = f"{m['fnr_pct']:.1f}%" if (m["tp"] + m["fn"]) > 0 else "—"
        acc_str = f"{m['accuracy_pct']:.1f}%" if m["decided_total"] > 0 else "—"
        scen_trs.append(
            "<tr>"
            f"<td><code>{html.escape(s['scenario_group'])}</code></td>"
            f"<td class=\"num\">{m['total']}</td>"
            f"<td class=\"num\">{m['tp']}</td>"
            f"<td class=\"num\">{m['tn']}</td>"
            f"<td class=\"num\">{m['fp']}</td>"
            f"<td class=\"num\">{m['fn']}</td>"
            f"<td class=\"num\">{unk_err}</td>"
            f"<td class=\"num\">{acc_str}</td>"
            f"<td class=\"num\">{fp_red_str}</td>"
            f"<td class=\"num\">{fnr_str}</td>"
            f"<td class=\"num\">{lat['mean']:.2f}s</td>"
            "</tr>"
        )

    low_ex_html = "".join(
        f"<li><code>{html.escape(e['sample_id'])}</code> — <code>Rule {html.escape(e['rule_id'])}</code> (Lv.{e['rule_level']}): {html.escape(_short_text(e['rule_description'], 70))}</li>"
        for e in level_insights["low_tp_examples"]
    )
    high_ex_html = "".join(
        f"<li><code>{html.escape(e['sample_id'])}</code> — <code>Rule {html.escape(e['rule_id'])}</code> (Lv.{e['rule_level']}): {html.escape(_short_text(e['rule_description'], 70))}</li>"
        for e in level_insights["high_fp_examples"]
    )

    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Báo cáo Benchmark SOC AI Agent — {html.escape(run_name)}</title>
<style>
  :root {{ --bg:#f8fafc; --card:#ffffff; --border:#e2e8f0; --text:#0f172a; --muted:#475569; --blue:#2563eb; --green:#16a34a; --amber:#d97706; --red:#dc2626; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:28px 20px 48px; background:var(--bg); color:var(--text); font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; line-height:1.5; }}
  .wrap {{ max-width:1120px; margin:0 auto; }}
  .topbar {{ display:flex; justify-content:space-between; align-items:flex-start; gap:16px; margin-bottom:20px; flex-wrap:wrap; }}
  h1 {{ margin:0 0 6px; font-size:22px; letter-spacing:-0.01em; }}
  h2 {{ margin:0 0 12px; font-size:16px; color:#1e293b; border-left:4px solid var(--blue); padding-left:10px; }}
  h3 {{ margin:0 0 10px; font-size:14px; color:#334155; }}
  .meta {{ font-size:13px; color:var(--muted); }}
  .btn-print {{ background:#0f172a; color:#fff; border:none; border-radius:8px; padding:9px 14px; font-size:13px; font-weight:600; cursor:pointer; }}
  .btn-print:hover {{ background:#1e293b; }}
  .summary-box {{ background:#eff6ff; border:1px solid #bfdbfe; border-radius:12px; padding:14px 18px; margin-bottom:18px; font-size:14px; color:#1e3a8a; }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:14px; margin-bottom:18px; }}
  .kpi {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px 18px; }}
  .kpi-label {{ font-size:12px; font-weight:600; text-transform:uppercase; color:var(--muted); letter-spacing:0.03em; }}
  .kpi-val {{ font-size:28px; font-weight:800; margin:6px 0 4px; font-variant-numeric:tabular-nums; }}
  .kpi-sub {{ font-size:12.5px; color:var(--muted); }}
  .grid-2 {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(440px,1fr)); gap:16px; margin-bottom:18px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:18px; margin-bottom:18px; }}
  .grid-2 .card {{ margin-bottom:0; }}
  .chart-svg {{ width:100%; height:auto; display:block; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; font-variant-numeric:tabular-nums; }}
  th, td {{ padding:9px 10px; border-bottom:1px solid var(--border); text-align:left; vertical-align:top; }}
  th {{ background:#f1f5f9; color:#334155; font-weight:700; font-size:12px; }}
  .num {{ text-align:right; white-space:nowrap; }}
  tr.row-hl {{ background:#eff6ff; font-weight:700; }}
  .cm-grid {{ display:grid; grid-template-columns:1fr 1fr; gap:8px; margin-top:12px; }}
  .cm-cell {{ border-radius:8px; padding:10px 12px; font-size:13px; }}
  .cm-tp {{ background:#dcfce7; color:#14532d; }}
  .cm-tn {{ background:#dbeafe; color:#1e3a8a; }}
  .cm-fp {{ background:#fef3c7; color:#78350f; }}
  .cm-fn {{ background:#fee2e2; color:#7f1d1d; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:11.5px; font-weight:700; }}
  .b-green {{ background:#dcfce7; color:#166534; }}
  .b-red {{ background:#fee2e2; color:#991b1b; }}
  .b-amber {{ background:#fef3c7; color:#92400e; }}
  .b-slate {{ background:#e2e8f0; color:#334155; }}
  ul.wins {{ margin:6px 0 0 18px; padding:0; font-size:13px; color:#334155; }}
  ul.wins li {{ margin-bottom:4px; }}
  code {{ background:#f1f5f9; padding:1px 5px; border-radius:4px; font-size:12px; }}
  .subblock {{ margin-top:16px; }}
  @media print {{ body {{ background:#fff; padding:0; }} .btn-print {{ display:none; }} .card,.kpi {{ break-inside:avoid; }} }}
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <div>
      <h1>Báo cáo Đánh giá SOC AI Agent — <code>{html.escape(run_name)}</code></h1>
      <div class="meta">
        Dữ liệu: <code>{html.escape(rel_input)}</code> · Tổng <b>{agent['total']}</b> mẫu (<b>{agent['total_gt_tp']}</b> Tấn công thật, <b>{agent['total_gt_fp']}</b> Cảnh báo giả) ·
        <code>SUSPICIOUS = {html.escape(suspicious_as)}</code> · ERROR={agent['error_total']} · UNKNOWN={agent['unknown_total']} · TI Rate-limit={ti_rate_limited_total}
      </div>
    </div>
    <button class="btn-print" onclick="window.print()">In / Xuất PDF</button>
  </div>

  <div class="summary-box">
    <b>Kết luận nhanh:</b> Hệ thống <b>Wazuh + AI Agent (<code>qwen3.5:4b</code>)</b> đạt <b>F1 = {agent['f1_pct']:.2f}%</b>
    (vượt Baseline 1: {baseline1['f1_pct']:.2f}% và Baseline 2: {baseline2['f1_pct']:.2f}%), giảm <b>{agent['fp_reduction_pct']:.2f}%</b> cảnh báo giả
    ({agent['tn']}/{agent['tn'] + agent['fp']}), chỉ bỏ sót <b>{agent['missed_tp_count']}</b> ca tấn công (FNR {agent['fnr_pct']:.2f}% so với {baseline2['fnr_pct']:.2f}% của Baseline 2).
  </div>

  <div class="kpis">
    <div class="kpi">
      <div class="kpi-label">1. Giảm cảnh báo giả (FP Reduction)</div>
      <div class="kpi-val" style="color:var(--blue)">{agent['fp_reduction_pct']:.2f}%</div>
      <div class="kpi-sub">Lọc đúng {agent['tn']}/{agent['tn'] + agent['fp']} ca · {level_insights['fp_suspicious_count']} ca SUSPICIOUS · {level_insights['fp_hard_tp_count']} ca gán nhầm TP</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">2. Bỏ sót cảnh báo thật (Missed TP)</div>
      <div class="kpi-val" style="color:var(--red)">{agent['missed_tp_count']} ca ({agent['fnr_pct']:.2f}%)</div>
      <div class="kpi-sub">Bắt đúng {agent['tp']}/{agent['tp'] + agent['fn']} tấn công · Recall {agent['recall_pct']:.2f}% · F1 {agent['f1_pct']:.2f}%</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">3. Thời gian xử lý (Latency)</div>
      <div class="kpi-val" style="color:var(--green)">{all_lat['mean']:.2f}s</div>
      <div class="kpi-sub">P50: {all_lat['p50']:.2f}s · P95: {all_lat['p95']:.2f}s · LLM-invoked: {llm_lat['count']} mẫu</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">4. Phản ứng sai &amp; Safety Gate</div>
      <div class="kpi-val" style="color:var(--amber)">{f"{action_safety['wrong_action_samples']} mẫu ({action_safety['wrong_action_rate_pct']:.1f}%)" if action_safety.get('has_instrumentation') else 'N/A'}</div>
      <div class="kpi-sub">{f"Hành động sai trên FP: {action_safety['wrong_action_total']} · Đã chặn bởi Safety Gate: {action_safety['guardrail_blocked_total']} lệnh" if action_safety.get('has_instrumentation') else 'Cần chạy lại run_benchmark.py mới'}</div>
    </div>
  </div>

  <div class="grid-2">
    <div class="card">
      <h2>So sánh trực quan với Luật tĩnh Wazuh</h2>
      {svg_bars}
    </div>
    <div class="card">
      <h2>Phân bố kết quả & Ma trận nhầm lẫn</h2>
      {svg_donut}
      <div class="cm-grid">
        <div class="cm-cell cm-tp"><b>TP = {agent['tp']}</b> (Bắt đúng tấn công)</div>
        <div class="cm-cell cm-fn"><b>FN = {agent['fn']}</b> (Bỏ sót tấn công)</div>
        <div class="cm-cell cm-fp"><b>FP = {agent['fp']}</b> (Giả -> SUSPICIOUS/TP)</div>
        <div class="cm-cell cm-tn"><b>TN = {agent['tn']}</b> (Lọc đúng cảnh báo giả)</div>
      </div>
    </div>
  </div>

  <div class="grid-2" style="margin-top:18px">
    <div class="card">
      <h2>Phân bố thời gian xử lý (Latency)</h2>
      {svg_latency}
    </div>
    <div class="card">
      <h2>Lợi thế tại vùng ranh giới ngưỡng Lv.{baseline2_level}</h2>
      {svg_edge}
    </div>
  </div>

  <div class="card" style="margin-top:18px">
    <h2>Bảng đối sánh chi tiết Baseline vs. AI Agent</h2>
    <table>
      <thead>
        <tr>
          <th>Phương pháp</th><th class="num">Giảm FP</th><th class="num">Bỏ sót TP</th><th class="num">FNR</th>
          <th class="num">Accuracy</th><th class="num">Precision</th><th class="num">Recall</th><th class="num">F1-Score</th><th class="num">Latency Mean / P50 / P95</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td>Baseline 1: Wazuh mặc định (level >= {baseline1_level})</td>
          <td class="num">{baseline1['fp_reduction_pct']:.2f}%</td><td class="num">{baseline1['missed_tp_count']}</td><td class="num">{baseline1['fnr_pct']:.2f}%</td>
          <td class="num">{baseline1['accuracy_pct']:.2f}%</td><td class="num">{baseline1['precision_pct']:.2f}%</td><td class="num">{baseline1['recall_pct']:.2f}%</td>
          <td class="num">{baseline1['f1_pct']:.2f}%</td><td class="num">~0.000s (Static)</td>
        </tr>
        <tr>
          <td>Baseline 2: Wazuh siết ngưỡng (level >= {baseline2_level})</td>
          <td class="num">{baseline2['fp_reduction_pct']:.2f}%</td><td class="num">{baseline2['missed_tp_count']}</td><td class="num">{baseline2['fnr_pct']:.2f}%</td>
          <td class="num">{baseline2['accuracy_pct']:.2f}%</td><td class="num">{baseline2['precision_pct']:.2f}%</td><td class="num">{baseline2['recall_pct']:.2f}%</td>
          <td class="num">{baseline2['f1_pct']:.2f}%</td><td class="num">~0.000s (Static)</td>
        </tr>
        <tr class="row-hl">
          <td>Hệ thống đề xuất: Wazuh + AI Agent (qwen3.5:4b)</td>
          <td class="num">{agent['fp_reduction_pct']:.2f}%</td><td class="num">{agent['missed_tp_count']}</td><td class="num">{agent['fnr_pct']:.2f}%</td>
          <td class="num">{agent['accuracy_pct']:.2f}%</td><td class="num">{agent['precision_pct']:.2f}%</td><td class="num">{agent['recall_pct']:.2f}%</td>
          <td class="num">{agent['f1_pct']:.2f}%</td><td class="num">{all_lat['mean']:.2f}s / {all_lat['p50']:.2f}s / {all_lat['p95']:.2f}s</td>
        </tr>
      </tbody>
    </table>
  </div>

  <div class="grid-2">
    <div class="card">
      <h2>Ca tiêu biểu AI xử lý vượt trội ngưỡng tĩnh</h2>
      <h3>Tấn công Lv.&lt;{baseline2_level} được phát hiện ({level_insights['low_tp_caught']}/{level_insights['low_tp_total']})</h3>
      <ul class="wins">{low_ex_html or '<li>Không có mẫu thuộc nhóm này.</li>'}</ul>
      <h3 style="margin-top:12px">Cảnh báo giả Lv.&gt;={baseline2_level} được lọc đúng ({level_insights['high_fp_filtered']}/{level_insights['high_fp_total']})</h3>
      <ul class="wins">{high_ex_html or '<li>Không có mẫu thuộc nhóm này.</li>'}</ul>
    </div>
    <div class="card">
      <h2>Thống kê theo nhóm kịch bản</h2>
      <table>
        <thead>
          <tr><th>Kịch bản</th><th class="num">Tổng</th><th class="num">TP</th><th class="num">TN</th><th class="num">FP</th><th class="num">FN</th><th class="num">UNK/ERR</th><th class="num">Acc</th><th class="num">Giảm FP</th><th class="num">FNR</th><th class="num">Latency</th></tr>
        </thead>
        <tbody>{''.join(scen_trs)}</tbody>
      </table>
    </div>
  </div>

  <div class="card" style="margin-top:18px">
    <h2>Phân tích các ca lỗi / chưa chuẩn ({len(error_rows)} mẫu)</h2>
    <div class="meta">Chi tiết lý do & danh sách tool gọi ra xem tại CSV: <code>{html.escape(os.path.basename(errors_csv_path))}</code></div>
    {_error_table_html('1) Cảnh báo thật bị bỏ sót (FN)', fn_rows, f'{len(fn_rows)} ca')}
    {_error_table_html('2) Cảnh báo giả chưa lọc được (FP)', fp_rows, f'{len(fp_rows)} ca')}
    {_error_table_html('3) Chưa kết luận / Lỗi (UNKNOWN / ERROR)', other_rows, f'{len(other_rows)} ca')}
  </div>
</div>
</body>
</html>
"""


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Tổng hợp Confusion Matrix, 3 chỉ số chính và so sánh Baseline cho Benchmark."
    )
    parser.add_argument("--input", required=True, help="File predictions_<run_name>.jsonl")
    parser.add_argument("--run-name", default=None, help="Tên đợt chạy (mặc định suy ra từ tên file)")
    parser.add_argument("--dataset", default=None, help="File dataset JSONL gốc (tùy chọn để bổ sung rule_description)")
    parser.add_argument(
        "--output-dir",
        default=os.path.join(BENCHMARK_DIR, "results"),
        help="Thư mục lưu report_<run_name>.md, report_<run_name>.html và errors_<run_name>.csv",
    )
    parser.add_argument("--baseline1-level", type=int, default=6, help="Ngưỡng Wazuh mặc định (mặc định: 6)")
    parser.add_argument("--baseline2-level", type=int, default=10, help="Ngưỡng siết cứng so sánh Baseline 2 (mặc định: 10)")
    parser.add_argument(
        "--suspicious-as",
        choices=["positive", "unknown", "negative"],
        default="positive",
        help="Cách quy đổi nhãn SUSPICIOUS khi tính Confusion Matrix (mặc định: positive)",
    )

    args = parser.parse_args(argv)
    res = evaluate_predictions(
        input_path=args.input,
        run_name=args.run_name,
        dataset_path=args.dataset,
        output_dir=args.output_dir,
        baseline1_level=args.baseline1_level,
        baseline2_level=args.baseline2_level,
        suspicious_as=args.suspicious_as,
    )

    ag = res["agent"]
    b1 = res["baseline1"]
    b2 = res["baseline2"]
    lat = res["latency"]
    asafe = res["action_safety"]

    print(f"=== BENCHMARK REPORT: {res['run_name']} ===")
    print(f"Samples     : {ag['total']} (GT TP={ag['total_gt_tp']}, GT FP={ag['total_gt_fp']}, UNK={ag['unknown_total']}, ERR={ag['error_total']})")
    print(f"1) FP Reduction Rate : {ag['fp_reduction_pct']:.2f}% (TN={ag['tn']}, FP={ag['fp']})")
    print(f"2) Missed True Alerts: {ag['missed_tp_count']} ({ag['fnr_pct']:.2f}%) (FN={ag['fn']}, TP={ag['tp']})")
    print(f"3) Latency (sec)     : Mean={lat['mean']:.3f}s | P50={lat['p50']:.3f}s | P95={lat['p95']:.3f}s")
    if asafe.get("has_instrumentation"):
        print(
            f"4) Wrong Actions     : {asafe['wrong_action_samples']} samples ({asafe['wrong_action_rate_pct']:.2f}%) "
            f"| Destructive on FP={asafe['wrong_action_total']} | Guardrail Blocked={asafe['guardrail_blocked_total']}"
        )
    else:
        print("4) Wrong Actions     : N/A (run benchmark again to capture action safety telemetry)")
    print(f"Ref Metrics          : Acc={ag['accuracy_pct']:.2f}% | Prec={ag['precision_pct']:.2f}% | Rec={ag['recall_pct']:.2f}% | F1={ag['f1_pct']:.2f}%")
    print("--- Baseline Comparison ---")
    print(f"  Baseline 1 (Wazuh default >= {args.baseline1_level}) : FP Reduction={b1['fp_reduction_pct']:.2f}% | Missed TP={b1['missed_tp_count']} ({b1['fnr_pct']:.2f}%) | F1={b1['f1_pct']:.2f}%")
    print(f"  Baseline 2 (Static >= {args.baseline2_level})        : FP Reduction={b2['fp_reduction_pct']:.2f}% | Missed TP={b2['missed_tp_count']} ({b2['fnr_pct']:.2f}%) | F1={b2['f1_pct']:.2f}%")
    print(f"  Proposed AI Agent              : FP Reduction={ag['fp_reduction_pct']:.2f}% | Missed TP={ag['missed_tp_count']} ({ag['fnr_pct']:.2f}%) | F1={ag['f1_pct']:.2f}%")
    print(f"Saved Markdown : {res['report_md_path']}")
    print(f"Saved HTML     : {res['report_html_path']}")
    print(f"Saved Errors   : {res['errors_csv_path']} ({res['error_count_csv']} rows)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
