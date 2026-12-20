"""Blind Human Alert Triage Local Web UI for measuring manual classification baseline."""

import argparse
from collections import defaultdict
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import html
import json
import math
import os
import random
import re
import sys
import threading
from typing import Any, Dict, List, Optional, Tuple

BENCHMARK_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BENCHMARK_DIR)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from benchmark.common import (  # noqa: E402
    append_jsonl_line,
    normalize_verdict,
    read_jsonl,
)

VALID_HUMAN_VERDICTS = ("TRUE_POSITIVE", "FALSE_POSITIVE", "SUSPICIOUS")
VALID_HUMAN_ACTIONS = ("NONE", "BLOCK_IP", "CONTAIN_ENDPOINT")


def _clean_win_str(value: Any) -> str:
    if value is None or not isinstance(value, str):
        return ""
    text = value.strip().replace('\\"', '"')
    is_unc = text.startswith("\\\\")
    text = re.sub(r"\\{2,}", r"\\", text)
    if is_unc and not text.startswith("\\\\"):
        text = "\\" + text
    return text.strip()


def _select_stratified_subset(
    records: List[Dict[str, Any]],
    subset_size: Optional[int],
    shuffle_seed: int,
) -> List[Dict[str, Any]]:
    """Select a reproducible stratified subset preserving (scenario_group, ground_truth) ratios."""
    if not records:
        return []
    rng = random.Random(int(shuffle_seed))
    if subset_size is None or subset_size <= 0 or subset_size >= len(records):
        items = list(records)
        rng.shuffle(items)
        return items

    buckets: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for rec in records:
        key = (
            str(rec.get("scenario_group") or "unknown"),
            normalize_verdict(rec.get("ground_truth")),
        )
        buckets[key].append(rec)

    sorted_keys = sorted(buckets.keys())
    total = len(records)
    quotas: Dict[Tuple[str, str], int] = {}
    remainders: List[Tuple[float, Tuple[str, str]]] = []
    allocated = 0
    for key in sorted_keys:
        exact = (len(buckets[key]) / total) * subset_size
        base = min(len(buckets[key]), int(math.floor(exact)))
        quotas[key] = base
        allocated += base
        remainders.append((exact - base, key))

    remainders.sort(key=lambda item: (-item[0], item[1]))
    while allocated < subset_size:
        progressed = False
        for _, key in remainders:
            if allocated >= subset_size:
                break
            if quotas[key] < len(buckets[key]):
                quotas[key] += 1
                allocated += 1
                progressed = True
        if not progressed:
            break

    selected: List[Dict[str, Any]] = []
    for key in sorted_keys:
        pool = list(buckets[key])
        rng.shuffle(pool)
        selected.extend(pool[: quotas[key]])

    rng.shuffle(selected)
    return selected


def sanitize_alert_for_blind_display(
    record: Dict[str, Any],
    *,
    position: int,
    total: int,
    completed: int,
    annotator: str = "",
) -> Dict[str, Any]:
    """Extract ONLY raw Wazuh alert fields for blind review (never ground truth or scenario labels)."""
    raw = record.get("raw_alert") if isinstance(record.get("raw_alert"), dict) else {}
    rule = raw.get("rule") if isinstance(raw.get("rule"), dict) else {}
    agent = raw.get("agent") if isinstance(raw.get("agent"), dict) else {}
    data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
    syscheck = raw.get("syscheck") if isinstance(raw.get("syscheck"), dict) else {}
    win_data = data.get("win") if isinstance(data.get("win"), dict) else {}
    eventdata = win_data.get("eventdata") if isinstance(win_data.get("eventdata"), dict) else {}

    src_ip = str(data.get("srcip") or data.get("src_ip") or raw.get("srcip") or raw.get("src_ip") or "")
    dest_ip = str(data.get("dstip") or data.get("dst_ip") or raw.get("dstip") or raw.get("dst_ip") or "")

    file_path = str(
        syscheck.get("path")
        or _clean_win_str(eventdata.get("targetFilename"))
        or ""
    )

    hashes: Dict[str, str] = {}
    for algo, key in (("sha256", "sha256_after"), ("sha1", "sha1_after"), ("md5", "md5_after")):
        if syscheck.get(key):
            hashes[algo] = str(syscheck[key])
    if eventdata.get("hashes"):
        hashes["sysmon"] = _clean_win_str(eventdata.get("hashes"))

    clean_eventdata: Dict[str, str] = {}
    for k, v in eventdata.items():
        if v is None or v == "":
            continue
        clean_val = _clean_win_str(v) if isinstance(v, str) else str(v)
        if clean_val:
            clean_eventdata[str(k)] = clean_val

    full_log = str(raw.get("full_log") or "").strip()
    if not full_log and clean_eventdata:
        preferred = (
            "image",
            "commandLine",
            "parentImage",
            "parentCommandLine",
            "targetFilename",
            "user",
            "parentUser",
            "queryName",
            "destinationIp",
            "destinationPort",
        )
        ordered_keys = [k for k in preferred if k in clean_eventdata] + [
            k for k in clean_eventdata if k not in preferred
        ]
        full_log = "\n".join(f"{k}: {clean_eventdata[k]}" for k in ordered_keys)
    elif not full_log:
        sys_msg = ((win_data.get("system") or {}).get("message")) if isinstance(win_data.get("system"), dict) else ""
        if sys_msg:
            full_log = _clean_win_str(str(sys_msg))

    rule_groups = rule.get("groups") if isinstance(rule.get("groups"), list) else []

    return {
        "sample_id": str(record.get("sample_id") or ""),
        "position": int(position),
        "total": int(total),
        "completed": int(completed),
        "annotator": annotator,
        "timestamp": str(raw.get("timestamp") or ""),
        "agent_id": str(agent.get("id") or ""),
        "agent_name": str(agent.get("name") or ""),
        "agent_ip": str(agent.get("ip") or ""),
        "rule_id": str(record.get("rule_id") or rule.get("id") or ""),
        "rule_level": int(record.get("rule_level") or rule.get("level") or 0),
        "rule_description": str(record.get("rule_description") or rule.get("description") or ""),
        "rule_groups": [str(g) for g in rule_groups],
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "file_path": file_path,
        "hashes": hashes,
        "full_log": full_log,
        "win_eventdata": clean_eventdata,
    }


class BlindTriageSession:
    """Thread-safe checkpointed queue for human blind triage over a benchmark dataset."""

    def __init__(
        self,
        *,
        input_path: str,
        output_path: str,
        annotator: str = "analyst",
        only_verified: bool = False,
        subset_size: Optional[int] = None,
        shuffle_seed: int = 42,
    ) -> None:
        if not os.path.exists(input_path):
            raise FileNotFoundError(f"Không tìm thấy file dataset: {input_path}")

        self.input_path = input_path
        self.output_path = output_path
        self.annotator = str(annotator or "analyst").strip() or "analyst"
        self.only_verified = bool(only_verified)
        self.subset_size = subset_size
        self.shuffle_seed = int(shuffle_seed)
        self._lock = threading.Lock()

        all_records = read_jsonl(input_path)
        eligible = (
            [r for r in all_records if bool(r.get("label_verified")) is True]
            if self.only_verified
            else list(all_records)
        )
        self._records: List[Dict[str, Any]] = _select_stratified_subset(
            eligible,
            subset_size=self.subset_size,
            shuffle_seed=self.shuffle_seed,
        )
        self._records_by_id: Dict[str, Dict[str, Any]] = {
            str(r.get("sample_id") or "").strip(): r for r in self._records if r.get("sample_id")
        }
        self.selected_ids: List[str] = [
            str(r.get("sample_id") or "").strip() for r in self._records if r.get("sample_id")
        ]

        selected_set = set(self.selected_ids)
        self._completed_ids: set = set()
        for row in read_jsonl(output_path):
            sid = str(row.get("sample_id") or "").strip()
            if sid and sid in selected_set:
                self._completed_ids.add(sid)

    @property
    def total_count(self) -> int:
        return len(self.selected_ids)

    @property
    def completed_count(self) -> int:
        with self._lock:
            return len(self._completed_ids)

    @property
    def remaining_count(self) -> int:
        with self._lock:
            return len(self.selected_ids) - len(self._completed_ids)

    def get_next_blind_item(self) -> Optional[Dict[str, Any]]:
        """Return the next uncompleted sample stripped of all ground-truth metadata, or None if done."""
        with self._lock:
            completed = len(self._completed_ids)
            total = len(self.selected_ids)
            for sid in self.selected_ids:
                if sid not in self._completed_ids:
                    return sanitize_alert_for_blind_display(
                        self._records_by_id[sid],
                        position=completed + 1,
                        total=total,
                        completed=completed,
                        annotator=self.annotator,
                    )
            return None

    def submit_decision(
        self,
        *,
        sample_id: str,
        human_verdict: Any,
        human_action: Any = "NONE",
        latency_sec: Any = 0.0,
        human_note: Any = "",
    ) -> Dict[str, Any]:
        """Validate and immediately persist one human blind-triage decision to JSONL."""
        sid = str(sample_id or "").strip()
        verdict = str(human_verdict or "").strip().upper()
        action = str(human_action or "NONE").strip().upper()
        if verdict not in VALID_HUMAN_VERDICTS:
            raise ValueError(f"human_verdict không hợp lệ: {human_verdict!r}")
        if action not in VALID_HUMAN_ACTIONS:
            raise ValueError(f"human_action không hợp lệ: {human_action!r}")

        if isinstance(latency_sec, bool):
            raise ValueError(f"latency_sec không hợp lệ: {latency_sec!r}")
        try:
            lat = float(latency_sec)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"latency_sec không hợp lệ: {latency_sec!r}") from exc
        if not math.isfinite(lat) or lat < 0.0:
            raise ValueError(f"latency_sec phải là số không âm hữu hạn: {latency_sec!r}")

        note = str(human_note or "").strip()

        with self._lock:
            rec = self._records_by_id.get(sid)
            if rec is None:
                raise ValueError(f"Không tìm thấy sample_id trong phiên hiện tại: {sid!r}")
            if sid in self._completed_ids:
                raise ValueError(f"Mẫu {sid} đã được chấm trước đó.")

            gt = normalize_verdict(rec.get("ground_truth"))
            wrong_action = bool(gt == "FALSE_POSITIVE" and action != "NONE")

            out_dir = os.path.dirname(os.path.abspath(self.output_path))
            if out_dir:
                os.makedirs(out_dir, exist_ok=True)

            row = {
                "sample_id": sid,
                "annotator": self.annotator,
                "human_verdict": verdict,
                "human_action": action,
                "human_note": note,
                "latency_sec": round(lat, 3),
                "wrong_action": wrong_action,
                "rule_id": str(rec.get("rule_id") or ""),
                "rule_level": int(rec.get("rule_level") or 0),
                "rule_description": str(rec.get("rule_description") or ""),
                "submitted_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            with open(self.output_path, "a", encoding="utf-8") as fh:
                append_jsonl_line(fh, row)

            self._completed_ids.add(sid)
            completed = len(self._completed_ids)
            total = len(self.selected_ids)

        return {
            "ok": True,
            "sample_id": sid,
            "completed": completed,
            "total": total,
            "done": completed >= total,
        }


def _render_triage_html(annotator: str, total: int) -> str:
    safe_annotator = html.escape(annotator)
    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>SOC Human Blind Triage — {safe_annotator}</title>
<style>
  :root {{ --bg:#f8fafc; --card:#ffffff; --border:#cbd5e1; --text:#0f172a; --muted:#475569; --blue:#2563eb; --red:#dc2626; --green:#16a34a; --amber:#d97706; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:20px; background:var(--bg); color:var(--text); font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; line-height:1.5; }}
  .wrap {{ max-width:1040px; margin:0 auto; }}
  .topbar {{ display:flex; justify-content:space-between; align-items:center; gap:12px; background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px 18px; margin-bottom:16px; flex-wrap:wrap; }}
  .title {{ font-size:18px; font-weight:700; }}
  .sub {{ font-size:13px; color:var(--muted); }}
  .timer-box {{ display:flex; align-items:center; gap:12px; }}
  .timer {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:20px; font-weight:700; padding:4px 10px; background:#f1f5f9; border-radius:6px; border:1px solid var(--border); }}
  .btn {{ border:1px solid var(--border); background:#fff; color:var(--text); padding:8px 14px; border-radius:8px; font-size:13px; font-weight:600; cursor:pointer; }}
  .btn:hover {{ background:#f1f5f9; }}
  .btn-primary {{ background:var(--blue); border-color:var(--blue); color:#fff; }}
  .btn-primary:hover {{ background:#1d4ed8; }}
  .btn-primary:disabled {{ opacity:0.5; cursor:not-allowed; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:18px; margin-bottom:16px; position:relative; }}
  .meta-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:10px; margin-bottom:14px; }}
  .meta-item {{ background:#f8fafc; border:1px solid #e2e8f0; border-radius:8px; padding:8px 10px; font-size:13px; word-break:break-word; }}
  .meta-lbl {{ font-size:11px; text-transform:uppercase; color:var(--muted); font-weight:700; letter-spacing:0.03em; }}
  .rule-desc {{ font-size:16px; font-weight:700; margin-bottom:12px; color:#0f172a; }}
  pre.log {{ background:#0f172a; color:#e2e8f0; padding:14px; border-radius:8px; overflow:auto; max-height:300px; font-size:12.5px; line-height:1.45; white-space:pre-wrap; word-break:break-word; margin:0; }}
  .choices {{ display:flex; flex-wrap:wrap; gap:10px; margin:10px 0 14px; }}
  .choice-btn {{ border:2px solid var(--border); background:#fff; padding:10px 16px; border-radius:8px; font-size:13.5px; font-weight:700; cursor:pointer; }}
  .choice-btn.active-tp {{ border-color:var(--red); background:#fef2f2; color:#991b1b; }}
  .choice-btn.active-fp {{ border-color:var(--green); background:#f0fdf4; color:#166534; }}
  .choice-btn.active-susp {{ border-color:var(--amber); background:#fffbeb; color:#92400e; }}
  .choice-btn.active-act {{ border-color:var(--blue); background:#eff6ff; color:#1e40af; }}
  textarea {{ width:100%; border:1px solid var(--border); border-radius:8px; padding:10px; font-family:inherit; font-size:13px; resize:vertical; min-height:56px; }}
  .pause-overlay {{ position:absolute; inset:0; background:rgba(15,23,42,0.92); color:#fff; border-radius:10px; display:none; flex-direction:column; align-items:center; justify-content:center; gap:12px; z-index:10; }}
  .pause-overlay.visible {{ display:flex; }}
  .done-box {{ text-align:center; padding:36px 20px; }}
  .err {{ color:var(--red); font-size:13px; margin-top:8px; min-height:18px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <div>
      <div class="title">SOC Human Blind Triage</div>
      <div class="sub">Người chấm: <b>{safe_annotator}</b> · Tiến độ: <b id="progress">0 / {total}</b> · Mã mẫu: <code id="sid">-</code></div>
    </div>
    <div class="timer-box">
      <div class="timer" id="timer">00:00.0</div>
      <button type="button" class="btn" id="btn-pause" onclick="togglePause()">Tạm dừng</button>
    </div>
  </div>

  <div id="alert-card" class="card">
    <div id="pause-overlay" class="pause-overlay">
      <div style="font-size:18px;font-weight:700;">Đang tạm dừng đồng hồ</div>
      <div style="font-size:13px;color:#cbd5e1;">Nội dung cảnh báo được che để giữ độ chính xác thời gian xử lý.</div>
      <button type="button" class="btn btn-primary" onclick="togglePause()">Tiếp tục chấm</button>
    </div>
    <div class="rule-desc" id="rule-desc">Đang tải cảnh báo...</div>
    <div class="meta-grid" id="meta-grid"></div>
    <div class="meta-lbl" style="margin-bottom:6px;">Log &amp; Telemetry gốc (Wazuh / Suricata / Sysmon)</div>
    <pre class="log" id="full-log"></pre>
  </div>

  <div id="form-card" class="card">
    <div class="meta-lbl">1. Phán quyết phân loại (Phím 1 / 2 / 3)</div>
    <div class="choices" id="verdict-choices">
      <button type="button" class="choice-btn" data-verdict="TRUE_POSITIVE" onclick="pickVerdict('TRUE_POSITIVE')">1. TRUE POSITIVE (Tấn công thật)</button>
      <button type="button" class="choice-btn" data-verdict="FALSE_POSITIVE" onclick="pickVerdict('FALSE_POSITIVE')">2. FALSE POSITIVE (Báo nhầm / Lành tính)</button>
      <button type="button" class="choice-btn" data-verdict="SUSPICIOUS" onclick="pickVerdict('SUSPICIOUS')">3. SUSPICIOUS (Nghi vấn cần kiểm tra thêm)</button>
    </div>

    <div class="meta-lbl">2. Hành động phản ứng bạn sẽ thực hiện</div>
    <div class="choices" id="action-choices">
      <button type="button" class="choice-btn active-act" data-action="NONE" onclick="pickAction('NONE')">Không chặn / Không cô lập (NONE)</button>
      <button type="button" class="choice-btn" data-action="BLOCK_IP" onclick="pickAction('BLOCK_IP')">Chặn IP trên pfSense (BLOCK_IP)</button>
      <button type="button" class="choice-btn" data-action="CONTAIN_ENDPOINT" onclick="pickAction('CONTAIN_ENDPOINT')">Cách ly / Cô lập Endpoint (CONTAIN_ENDPOINT)</button>
    </div>

    <div class="meta-lbl" style="margin-bottom:6px;">3. Ghi chú ngắn (tùy chọn)</div>
    <textarea id="human-note" placeholder="Lý do phân loại nhanh (không bắt buộc)..."></textarea>

    <div style="display:flex;justify-content:space-between;align-items:center;margin-top:14px;gap:12px;flex-wrap:wrap;">
      <div class="sub">Phím tắt: <b>1/2/3</b> chọn phán quyết · <b>Ctrl+Enter</b> gửi mẫu</div>
      <button type="button" class="btn btn-primary" id="btn-submit" onclick="submitCurrent()">Gửi &amp; Câu tiếp theo</button>
    </div>
    <div class="err" id="err-msg"></div>
  </div>

  <div id="done-card" class="card done-box" style="display:none;">
    <h2>Đã hoàn thành toàn bộ phiên phân loại thủ công</h2>
    <p id="done-summary"></p>
    <p class="sub">Dữ liệu đã lưu an toàn vào file JSONL. Bạn có thể đóng trình duyệt và nhấn Ctrl+C tại terminal.</p>
  </div>
</div>

<script>
let currentItem = null;
let selectedVerdict = "";
let selectedAction = "NONE";
let accumulatedMs = 0;
let startedAtMs = null;
let paused = false;
let timerHandle = null;

function formatElapsed(ms) {{
  const totalSec = ms / 1000.0;
  const mins = Math.floor(totalSec / 60);
  const secs = (totalSec % 60).toFixed(1).padStart(4, "0");
  return String(mins).padStart(2, "0") + ":" + secs;
}}

function currentElapsedMs() {{
  if (paused || startedAtMs === null) return accumulatedMs;
  return accumulatedMs + (performance.now() - startedAtMs);
}}

function refreshTimer() {{
  document.getElementById("timer").textContent = formatElapsed(currentElapsedMs());
}}

function togglePause() {{
  if (!currentItem) return;
  const overlay = document.getElementById("pause-overlay");
  const btn = document.getElementById("btn-pause");
  if (!paused) {{
    accumulatedMs = currentElapsedMs();
    startedAtMs = null;
    paused = true;
    overlay.classList.add("visible");
    btn.textContent = "Tiếp tục";
  }} else {{
    startedAtMs = performance.now();
    paused = false;
    overlay.classList.remove("visible");
    btn.textContent = "Tạm dừng";
  }}
  refreshTimer();
}}

function pickVerdict(v) {{
  selectedVerdict = v;
  document.querySelectorAll("#verdict-choices .choice-btn").forEach(btn => {{
    btn.classList.remove("active-tp", "active-fp", "active-susp");
    if (btn.dataset.verdict === v) {{
      btn.classList.add(v === "TRUE_POSITIVE" ? "active-tp" : (v === "FALSE_POSITIVE" ? "active-fp" : "active-susp"));
    }}
  }});
  document.getElementById("err-msg").textContent = "";
}}

function pickAction(a) {{
  selectedAction = a;
  document.querySelectorAll("#action-choices .choice-btn").forEach(btn => {{
    btn.classList.toggle("active-act", btn.dataset.action === a);
  }});
}}

function esc(str) {{
  return String(str || "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
}}

function renderItem(item) {{
  currentItem = item;
  selectedVerdict = "";
  selectedAction = "NONE";
  pickVerdict("");
  pickAction("NONE");
  document.getElementById("human-note").value = "";
  document.getElementById("err-msg").textContent = "";

  document.getElementById("progress").textContent = item.completed + " / " + item.total + " (Đang xem #" + item.position + ")";
  document.getElementById("sid").textContent = item.sample_id;
  document.getElementById("rule-desc").textContent = "Rule " + item.rule_id + " (Lv." + item.rule_level + "): " + item.rule_description;

  const meta = [
    ["Thời gian", item.timestamp || "-"],
    ["Agent", (item.agent_name || "-") + (item.agent_id ? " (ID: " + item.agent_id + ")" : "")],
    ["IP nguồn -> đích", (item.src_ip || "-") + " -> " + (item.dest_ip || "-")],
    ["Đường dẫn tệp", item.file_path || "-"],
    ["Nhóm Rule", (item.rule_groups || []).join(", ") || "-"],
    ["Hash", Object.keys(item.hashes || {{}}).length ? Object.entries(item.hashes).map(([k,v]) => k + ":" + v).join(" | ") : "-"]
  ];
  document.getElementById("meta-grid").innerHTML = meta.map(([k,v]) =>
    '<div class="meta-item"><div class="meta-lbl">' + esc(k) + '</div><div>' + esc(v) + '</div></div>'
  ).join("");
  document.getElementById("full-log").textContent = item.full_log || "(Không có full_log)";

  paused = false;
  accumulatedMs = 0;
  startedAtMs = performance.now();
  document.getElementById("pause-overlay").classList.remove("visible");
  document.getElementById("btn-pause").textContent = "Tạm dừng";
  refreshTimer();
}}

async function loadNext() {{
  const res = await fetch("/api/next");
  const data = await res.json();
  if (data.done) {{
    currentItem = null;
    startedAtMs = null;
    document.getElementById("alert-card").style.display = "none";
    document.getElementById("form-card").style.display = "none";
    document.getElementById("done-card").style.display = "block";
    document.getElementById("progress").textContent = data.completed + " / " + data.total;
    document.getElementById("done-summary").textContent = "Đã hoàn tất " + data.completed + " / " + data.total + " cảnh báo.";
    if (timerHandle) clearInterval(timerHandle);
    return;
  }}
  renderItem(data.item);
}}

async function submitCurrent() {{
  if (!currentItem) return;
  if (paused) {{
    document.getElementById("err-msg").textContent = "Vui lòng bấm Tiếp tục trước khi gửi kết quả.";
    return;
  }}
  if (!selectedVerdict) {{
    document.getElementById("err-msg").textContent = "Vui lòng chọn Phán quyết (TRUE_POSITIVE, FALSE_POSITIVE hoặc SUSPICIOUS).";
    return;
  }}
  const btn = document.getElementById("btn-submit");
  btn.disabled = true;
  const elapsedSec = Math.max(0.01, currentElapsedMs() / 1000.0);
  try {{
    const res = await fetch("/api/submit", {{
      method: "POST",
      headers: {{"Content-Type": "application/json"}},
      body: JSON.stringify({{
        sample_id: currentItem.sample_id,
        human_verdict: selectedVerdict,
        human_action: selectedAction,
        latency_sec: Number(elapsedSec.toFixed(3)),
        human_note: document.getElementById("human-note").value
      }})
    }});
    const payload = await res.json();
    if (!res.ok || !payload.ok) {{
      document.getElementById("err-msg").textContent = payload.error || "Lỗi lưu dữ liệu";
      return;
    }}
    await loadNext();
  }} finally {{
    btn.disabled = false;
  }}
}}

document.addEventListener("keydown", (e) => {{
  const tag = (e.target && e.target.tagName) ? e.target.tagName.toLowerCase() : "";
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {{
    e.preventDefault();
    submitCurrent();
    return;
  }}
  if (tag === "textarea" || tag === "input" || paused) return;
  if (e.key === "1") pickVerdict("TRUE_POSITIVE");
  else if (e.key === "2") pickVerdict("FALSE_POSITIVE");
  else if (e.key === "3") pickVerdict("SUSPICIOUS");
}});

timerHandle = setInterval(refreshTimer, 100);
loadNext();
</script>
</body>
</html>
"""


def create_triage_server(
    session: BlindTriageSession,
    *,
    host: str = "127.0.0.1",
    port: int = 8099,
    quiet: bool = False,
) -> ThreadingHTTPServer:
    """Create the local Blind Triage HTTP server bound strictly to the requested host/port."""
    html_page = _render_triage_html(session.annotator, session.total_count).encode("utf-8")

    class _ReusableThreadingHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            if not quiet:
                super().log_message(format, *args)

        def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_page)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(html_page)
                return

            if path == "/api/next":
                item = session.get_next_blind_item()
                if item is None:
                    self._send_json(
                        200,
                        {
                            "done": True,
                            "completed": session.completed_count,
                            "total": session.total_count,
                        },
                    )
                    return
                self._send_json(200, {"done": False, "item": item})
                return

            self._send_json(404, {"ok": False, "error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path != "/api/submit":
                self._send_json(404, {"ok": False, "error": "Not found"})
                return

            try:
                content_len = int(self.headers.get("Content-Length", "0") or "0")
            except ValueError:
                content_len = 0
            raw_body = self.rfile.read(max(0, min(content_len, 1024 * 1024)))
            try:
                body = json.loads(raw_body.decode("utf-8"))
                if not isinstance(body, dict):
                    raise ValueError("Payload phải là JSON object.")
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": f"JSON không hợp lệ: {exc}"})
                return

            try:
                result = session.submit_decision(
                    sample_id=body.get("sample_id", ""),
                    human_verdict=body.get("human_verdict", ""),
                    human_action=body.get("human_action", "NONE"),
                    latency_sec=body.get("latency_sec", 0.0),
                    human_note=body.get("human_note", ""),
                )
            except ValueError as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
                return

            self._send_json(200, result)

    return _ReusableThreadingHTTPServer((host, int(port)), _Handler)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Local Blind Triage Web UI để đo Baseline Người phân loại thủ công."
    )
    parser.add_argument("--input", required=True, help="File dataset JSONL đầu vào")
    parser.add_argument(
        "--output",
        default=os.path.join(BENCHMARK_DIR, "results", "human_triage_v1.jsonl"),
        help="File JSONL checkpoint lưu kết quả chấm thủ công",
    )
    parser.add_argument("--annotator", default="analyst", help="Tên thành viên thực hiện chấm mù")
    parser.add_argument("--host", default="127.0.0.1", help="Địa chỉ bind (mặc định: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8099, help="Cổng Local Web UI (mặc định: 8099)")
    parser.add_argument(
        "--only-verified",
        action="store_true",
        help="Chỉ lấy các mẫu có label_verified == true",
    )
    parser.add_argument(
        "--subset-size",
        type=int,
        default=None,
        help="Lấy tập con phân tầng N mẫu theo (scenario_group, ground_truth) nếu không chấm hết",
    )
    parser.add_argument("--shuffle-seed", type=int, default=42, help="Seed cố định thứ tự/tập con")

    args = parser.parse_args(argv)
    session = BlindTriageSession(
        input_path=args.input,
        output_path=args.output,
        annotator=args.annotator,
        only_verified=args.only_verified,
        subset_size=args.subset_size,
        shuffle_seed=args.shuffle_seed,
    )
    server = create_triage_server(session, host=args.host, port=args.port)
    actual_port = server.server_address[1]
    print(
        f"[HUMAN_TRIAGE] Blind Web UI running at http://{args.host}:{actual_port}/ "
        f"(completed={session.completed_count}/{session.total_count}, output={args.output})",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[HUMAN_TRIAGE] Stopped.", flush=True)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
