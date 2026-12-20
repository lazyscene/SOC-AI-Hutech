"""Pure Alert -> Finding -> Case domain engine (no web.state, threading, or disk I/O)."""

from datetime import datetime, timedelta, timezone
import os
import re
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.case_features import compute_case_features
from core.models import is_empty_file_hash
from core.parsers import extract_mitre_tags

VN_TZ = timezone(timedelta(hours=7))

VERDICT_RANK: Dict[str, int] = {
    "FALSE POSITIVE": 1,
    "UNKNOWN": 2,
    "SUSPICIOUS": 3,
    "TRUE POSITIVE": 4,
}

_EVICTION_VERDICT_PRIORITY: Dict[str, int] = {
    "FALSE POSITIVE": 0,
    "UNKNOWN": 1,
    "SUSPICIOUS": 2,
    "TRUE POSITIVE": 3,
}

_FEATURE_SNAPSHOT_KEYS: Tuple[str, ...] = (
    "unique_dest_ports_count",
    "unique_dest_ips_count",
    "alert_count",
    "unique_file_paths_count",
    "unique_hashes_count",
    "unique_processes_count",
)

_PLACEHOLDER_VALUES = frozenset({"", "unknown", "none", "null", "n/a", "-"})
_TARGET_FILENAME_RE = re.compile(
    r"(?:^|\|\s*|\s)TargetFilename\s*=\s*(\"[^\"]+\"|'[^']+'|[^|\r\n]+)",
    re.IGNORECASE,
)
_MITRE_ID_RE = re.compile(r"T1\d{3}(?:\.\d{3})?", re.IGNORECASE)


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, int(float(raw)))
    except Exception:
        return default


def _env_float(name: str, default: float, minimum: float = 0.1) -> float:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, float(raw))
    except Exception:
        return default


def get_max_findings_per_case() -> int:
    return _env_int("SOC_MAX_FINDINGS_PER_CASE", 50, minimum=1)


def get_max_alerts_per_finding() -> int:
    return _env_int("SOC_MAX_ALERTS_PER_FINDING", 50, minimum=1)


def get_pending_finding_queue_max() -> int:
    return _env_int("SOC_PENDING_FINDING_QUEUE_MAX", 5, minimum=1)


def get_case_replay_max_findings() -> int:
    return _env_int("SOC_CASE_REPLAY_MAX_FINDINGS", 5, minimum=1)


def get_case_alert_projection_cap() -> int:
    return _env_int("SOC_CASE_ALERT_PROJECTION_CAP", 200, minimum=1)


def _get_feature_growth_factor() -> float:
    return _env_float("SOC_FEATURE_GROWTH_FACTOR", 5.0, minimum=1.1)


def _get_min_ports_reanalyze() -> int:
    return _env_int("SOC_FEATURE_MIN_PORTS_REANALYZE", 5, minimum=1)


def _get_min_alerts_reanalyze() -> int:
    return _env_int("SOC_FEATURE_MIN_ALERTS_REANALYZE", 10, minimum=1)


def _get_max_feature_reanalyses() -> int:
    return _env_int("SOC_MAX_FEATURE_REANALYSES", 2, minimum=0)


def _get_burst_window_seconds() -> int:
    return _env_int("SOC_SLM_BURST_WINDOW", 60, minimum=1)


def _get_burst_threshold() -> int:
    return _env_int("SOC_SLM_BURST_THRESHOLD", 10, minimum=1)


def _get_burst_cooldown_seconds() -> int:
    return _env_int("SOC_SLM_BURST_COOLDOWN", 120, minimum=0)


def _default_format_ts(ts: float) -> str:
    return datetime.fromtimestamp(float(ts), tz=VN_TZ).strftime("%H:%M:%S")


def _normalize_file_path(raw: Any) -> str:
    s = str(raw or "").strip().strip("\"'").strip()
    if not s or s.lower() in _PLACEHOLDER_VALUES:
        return ""
    s = s.replace("\\", "/")
    s = re.sub(r"/+", "/", s)
    return s.lower()


def _extract_alert_file_path(alert: Dict[str, Any]) -> str:
    norm = _normalize_file_path(alert.get("file_path"))
    if norm:
        return norm
    full_log = str(alert.get("full_log") or "")
    if full_log:
        m = _TARGET_FILENAME_RE.search(full_log)
        if m:
            return _normalize_file_path(m.group(1))
    return ""


def _normalize_process_basename(raw: Any) -> str:
    s = str(raw or "").strip().strip("\"'").strip()
    if not s or s.lower() in _PLACEHOLDER_VALUES:
        return ""
    s = s.replace("\\", "/")
    base = s.rsplit("/", 1)[-1].strip().lower()
    return "" if base in _PLACEHOLDER_VALUES else base


def _extract_ids_signature(title: str, rule_id: str) -> Tuple[str, str]:
    raw = str(title or "").strip()
    rid = str(rule_id or "").strip()
    if rid == "100200" or raw.lower().startswith("suricata nids:"):
        sig = re.sub(r"\s*\(\d{1,3}(?:\.\d{1,3}){3}\s*->\s*[^)]+\)\s*$", "", raw).strip()
        sig = re.sub(r"\s*#\d+\s*$", "", sig).strip()
        return sig.lower()[:220], sig
    return "", ""


def _extract_mitre_codes(mitre_items: Any) -> List[str]:
    if not mitre_items:
        return []
    if isinstance(mitre_items, str):
        items = [mitre_items]
    elif isinstance(mitre_items, list):
        items = mitre_items
    else:
        return []

    codes: List[str] = []
    for item in items:
        text = str(item or "").strip().upper()
        if not text:
            continue
        found = _MITRE_ID_RE.findall(text)
        if found:
            for c in found:
                c_up = c.upper()
                if c_up not in codes:
                    codes.append(c_up)
        elif text not in codes:
            codes.append(text)
    return codes


def _split_dedup_ti(raw: Optional[str]) -> List[str]:
    parts: List[str] = []
    seen = set()
    for chunk in str(raw or "").split("|"):
        clean = chunk.strip()
        if clean and clean not in seen:
            seen.add(clean)
            parts.append(clean)
    return parts


def _compute_worst_verdict(verdicts: List[str]) -> str:
    if not verdicts:
        return "UNKNOWN"
    best = "FALSE POSITIVE"
    best_rank = 0
    for v in verdicts:
        norm = str(v or "UNKNOWN").strip().upper()
        rank = VERDICT_RANK.get(norm, 2)
        if rank > best_rank:
            best_rank = rank
            best = norm if norm in VERDICT_RANK else "UNKNOWN"
    return best


def _extract_feature_snapshot(obj: Dict[str, Any]) -> Dict[str, int]:
    feats = obj.get("features") if isinstance(obj.get("features"), dict) else {}
    if feats:
        return {k: int(feats.get(k, 0) or 0) for k in _FEATURE_SNAPSHOT_KEYS}
    return {
        "unique_dest_ports_count": 0,
        "unique_dest_ips_count": len(obj.get("victim_ips") or []),
        "alert_count": int(obj.get("alert_count", 0) or 0),
        "unique_file_paths_count": 1 if obj.get("file_path") else len(obj.get("seen_file_paths") or []),
        "unique_hashes_count": 1 if obj.get("primary_hash") else len(obj.get("seen_hashes") or []),
        "unique_processes_count": 1 if obj.get("process_name") else len(obj.get("seen_processes") or []),
    }


def _merge_mitre_tags(
    existing_tags: List[str],
    existing_seen_ids: List[str],
    new_tags: Optional[List[str]],
) -> None:
    if not new_tags:
        return
    existing_codes = set(_extract_mitre_codes(existing_tags))
    for tag in new_tags:
        if not tag:
            continue
        tag_str = str(tag).strip()
        if not tag_str:
            continue
        tag_codes = _extract_mitre_codes([tag_str])
        if tag_str not in existing_tags:
            if len(tag_codes) == 1 and tag_codes[0] in existing_codes:
                bare_idx = next(
                    (i for i, t in enumerate(existing_tags) if str(t).strip().upper() == tag_codes[0]),
                    None,
                )
                if bare_idx is not None and len(tag_str) > len(str(existing_tags[bare_idx]).strip()):
                    existing_tags[bare_idx] = tag_str
                continue
            existing_tags.append(tag_str)
            existing_codes.update(tag_codes)
    for code in _extract_mitre_codes(new_tags):
        if code not in existing_seen_ids:
            existing_seen_ids.append(code)


def derive_finding_key(domain: str, alert: dict) -> Tuple[str, str, str]:
    """Derive deterministic (finding_key, human_title, key_kind) for an alert."""
    dom = str(domain or "").strip().upper()
    rule_id = str(alert.get("rule_id") or "").strip()
    title = str(alert.get("title") or "").strip()
    full_log = str(alert.get("full_log") or "")

    if dom == "NETWORK":
        if rule_id == "100101" or "filterlog" in full_log.lower():
            return "NET_FW:100101", "pfSense firewall blocked traffic (rule 100101)", "NET_FW"
        sig_norm, sig_disp = _extract_ids_signature(title, rule_id)
        if sig_norm:
            return f"NET_IDS:{sig_norm[:180]}", sig_disp or title or f"Suricata IDS (rule {rule_id})", "NET_IDS"
        return f"NET_RULE:{rule_id or 'unknown'}", title or f"Network rule {rule_id or 'unknown'}", "NET_RULE"

    norm_path = _extract_alert_file_path(alert)
    raw_hash = str(alert.get("primary_hash") or "").strip().lower()
    norm_hash = (
        raw_hash
        if (raw_hash and raw_hash not in _PLACEHOLDER_VALUES and not is_empty_file_hash(raw_hash))
        else ""
    )
    norm_proc = _normalize_process_basename(alert.get("process_name"))

    if norm_path:
        short_name = norm_path.rsplit("/", 1)[-1] or norm_path
        human_title = title if title else f"File activity ({short_name})"
        return f"EP_FILE:{norm_path}", human_title, "EP_FILE"
    if norm_hash:
        return f"EP_HASH:{norm_hash}", title or f"File hash {norm_hash[:12]}", "EP_HASH"
    if norm_proc:
        return f"EP_PROC:{norm_proc}:{rule_id or '0'}", title or f"{norm_proc} (rule {rule_id or '0'})", "EP_PROC"
    return f"EP_RULE:{rule_id or 'unknown'}", title or f"Endpoint rule {rule_id or 'unknown'}", "EP_RULE"


def _scoped_src_ip(case: Dict[str, Any], fnd: Dict[str, Any]) -> Optional[str]:
    """Pass src_ip only for NETWORK NET_FW:100101 so live window traffic never leaks into sibling NET_IDS Findings."""
    domain = str(fnd.get("domain") or case.get("domain") or "").strip().upper()
    if domain != "NETWORK":
        return None
    fk = str(fnd.get("finding_key") or "")
    rule_ids = [str(r or "").strip() for r in (fnd.get("rule_ids") or [])]
    if fk == "NET_FW:100101" or "100101" in rule_ids:
        src_ip = str(case.get("src_ip") or "").strip()
        return src_ip if src_ip.lower() not in _PLACEHOLDER_VALUES else None
    return None


def _finding_feature_view(case: Dict[str, Any], fnd: Dict[str, Any]) -> Dict[str, Any]:
    scoped_src = _scoped_src_ip(case, fnd)
    fnd_alerts = [a for a in (fnd.get("alerts") or []) if isinstance(a, dict)]
    seen_paths = [fnd["file_path"]] if fnd.get("file_path") else []
    seen_hashes = [fnd["primary_hash"]] if fnd.get("primary_hash") else []
    seen_procs = [fnd["process_name"]] if fnd.get("process_name") else []
    return {
        "id": fnd.get("id"),
        "finding_key": fnd.get("finding_key"),
        "domain": fnd.get("domain") or case.get("domain") or "UNKNOWN",
        "src_ip": scoped_src or "",
        "alert_count": int(fnd.get("alert_count", 0) or 0),
        "seen_rule_ids": list(fnd.get("rule_ids") or []),
        "seen_file_paths": seen_paths,
        "seen_hashes": seen_hashes,
        "seen_processes": seen_procs,
        "created_at_ts": fnd.get("created_at_ts"),
        "last_alert_ts": fnd.get("last_alert_ts"),
        "features": fnd.get("features") if isinstance(fnd.get("features"), dict) else {},
        "incident_alerts": fnd_alerts,
    }


def _next_finding_id(case: Dict[str, Any]) -> str:
    case_id = str(case.get("id") or "CASE").strip()
    suffix = case_id.split("-", 1)[-1] if "-" in case_id else case_id
    existing_nums = []
    for f in (case.get("findings") or []):
        if isinstance(f, dict):
            fid = str(f.get("id") or "")
            if "-" in fid:
                tail = fid.rsplit("-", 1)[-1]
                if tail.isdigit():
                    existing_nums.append(int(tail))
    seq = max([int(case.get("next_finding_seq", 0) or 0)] + existing_nums) + 1
    case["next_finding_seq"] = seq
    return f"FND-{suffix}-{seq:02d}"


def _new_finding_record(
    finding_id: str,
    finding_key: str,
    key_kind: str,
    domain: str,
    title: str,
    ts: float,
    fmt_ts: Callable[[float], str],
) -> Dict[str, Any]:
    return {
        "id": finding_id,
        "finding_key": finding_key,
        "key_kind": key_kind,
        "domain": domain,
        "title": title,
        "rule_ids": [],
        "primary_hash": None,
        "file_path": None,
        "process_name": None,
        "process_id": None,
        "encoded_payload": None,
        "verdict": "UNKNOWN",
        "verdict_history": [],
        "mitre_tags": [],
        "seen_mitre_ids": [],
        "ti_entries": [],
        "ti_summary": None,
        "summary": "",
        "summary_verdict_rank": 0,
        "features": {},
        "last_slm_features": {},
        "feature_reanalysis_count": 0,
        "pending_mitre_refresh": False,
        "feature_crosscheck_warning": None,
        "alert_count": 0,
        "slm_calls": 0,
        "max_level": 0,
        "status": "OPEN",
        "is_malicious_redrop": False,
        "redrop_count": 0,
        "last_burst_slm_ts": 0.0,
        "analysis_history": [],
        "alerts": [],
        "created_at": fmt_ts(ts),
        "updated_at": fmt_ts(ts),
        "created_at_ts": ts,
        "last_alert_ts": ts,
        "analyzed_at_ts": None,
    }


def _append_bounded_finding_alert(fnd: Dict[str, Any], rec: Dict[str, Any], max_alerts: int) -> None:
    """Keep opening alert[0] plus newest (max_alerts - 1) alerts."""
    fnd_alerts = fnd.setdefault("alerts", [])
    fnd_alerts.append(rec)
    while len(fnd_alerts) > max_alerts:
        if len(fnd_alerts) >= 2:
            fnd_alerts.pop(1)
        else:
            fnd_alerts.pop(0)


def _append_fair_case_alert_projection(case: Dict[str, Any], rec: Dict[str, Any], cap: int) -> None:
    """Evict oldest non-opening alert from the Finding holding the highest projected count (>= 2)."""
    inc_alerts = case.setdefault("incident_alerts", [])
    inc_alerts.append(rec)
    while len(inc_alerts) > cap:
        positions_by_fid: Dict[str, List[int]] = {}
        for idx, item in enumerate(inc_alerts):
            fid = str((item or {}).get("finding_id") or "") if isinstance(item, dict) else ""
            positions_by_fid.setdefault(fid, []).append(idx)

        eligible = [(fid, idxs) for fid, idxs in positions_by_fid.items() if len(idxs) >= 2]
        if eligible:
            # Largest count first; break ties by earliest appearance so older flood bursts yield first
            _, target_idxs = max(eligible, key=lambda pair: (len(pair[1]), -pair[1][0]))
            inc_alerts.pop(target_idxs[1])
        else:
            inc_alerts.pop(0)


def _evict_finding_for_cap(case: Dict[str, Any], max_findings: int) -> None:
    findings = case.get("findings") or []
    queue = case.get("pending_finding_queue") or []
    queued_ids = {q.get("finding_id") for q in queue if isinstance(q, dict) and q.get("finding_id")}
    active_id = case.get("active_finding_id") if case.get("is_analyzing") else None
    protected_ids = set(queued_ids)
    if active_id:
        protected_ids.add(active_id)

    while len(findings) >= max_findings:
        all_items = [(idx, f) for idx, f in enumerate(findings) if isinstance(f, dict)]
        if not all_items:
            break
        # Never evict TRUE POSITIVE if any lower-severity Finding exists; prefer non-protected first
        non_prot_non_tp = [
            (idx, f) for idx, f in all_items
            if f.get("id") not in protected_ids and str(f.get("verdict") or "").upper() != "TRUE POSITIVE"
        ]
        non_prot = [(idx, f) for idx, f in all_items if f.get("id") not in protected_ids]
        any_non_tp = [(idx, f) for idx, f in all_items if str(f.get("verdict") or "").upper() != "TRUE POSITIVE"]
        candidates = non_prot_non_tp or any_non_tp or non_prot or all_items
        evict_idx, evicted = min(
            candidates,
            key=lambda pair: (
                1 if pair[1].get("id") in queued_ids else 0,
                _EVICTION_VERDICT_PRIORITY.get(str(pair[1].get("verdict") or "UNKNOWN").upper(), 1),
                float(pair[1].get("last_alert_ts") or pair[1].get("created_at_ts") or 0.0),
                pair[0],
            ),
        )
        findings.pop(evict_idx)
        evicted_id = evicted.get("id")
        if evicted_id and isinstance(queue, list):
            queue[:] = [q for q in queue if not (isinstance(q, dict) and q.get("finding_id") == evicted_id)]


def _compute_finding_feature_growth(
    fnd: Dict[str, Any],
    domain: str,
    is_analyzing: bool,
) -> List[str]:
    reasons: List[str] = []
    cur_feats = fnd.get("features") if isinstance(fnd.get("features"), dict) else {}
    last_feats = fnd.get("last_slm_features") if isinstance(fnd.get("last_slm_features"), dict) else {}
    has_explicit_baseline = bool(last_feats) or bool(is_analyzing)
    baseline = last_feats if last_feats else {k: 1 for k in _FEATURE_SNAPSHOT_KEYS}
    growth_factor = _get_feature_growth_factor()
    min_ports_floor = _get_min_ports_reanalyze()
    min_alerts_floor = _get_min_alerts_reanalyze()

    if domain == "NETWORK":
        base_ports = max(1, int(baseline.get("unique_dest_ports_count", 0) or 0))
        cur_ports = int(cur_feats.get("unique_dest_ports_count", 0) or 0)
        if cur_ports >= min_ports_floor and cur_ports >= base_ports * growth_factor:
            reasons.append(f"Biến động đặc trưng mạng: cổng đích {base_ports} -> {cur_ports}")

        base_ips = max(1, int(baseline.get("unique_dest_ips_count", 0) or 0))
        cur_ips = int(cur_feats.get("unique_dest_ips_count", 0) or 0)
        if cur_ips >= min_ports_floor and cur_ips >= base_ips * growth_factor:
            reasons.append(f"Biến động đặc trưng mạng: IP đích {base_ips} -> {cur_ips}")

    if domain == "ENDPOINT" and has_explicit_baseline:
        for label, key in (
            ("đường dẫn tệp", "unique_file_paths_count"),
            ("mã hash", "unique_hashes_count"),
            ("tiến trình", "unique_processes_count"),
        ):
            base_val = max(1, int(baseline.get(key, 0) or 0))
            cur_val = int(cur_feats.get(key, 0) or 0)
            if cur_val >= min_ports_floor and cur_val >= base_val * growth_factor:
                reasons.append(f"Biến động đặc trưng Endpoint: {label} {base_val} -> {cur_val}")

    live_cnt = int(cur_feats.get("live_event_count", 0) or 0)
    if has_explicit_baseline or live_cnt >= min_alerts_floor:
        base_alerts = max(1, int(baseline.get("alert_count", 0) or 0))
        cur_alerts = int(cur_feats.get("alert_count", 0) or 0)
        if cur_alerts >= min_alerts_floor and cur_alerts >= base_alerts * growth_factor:
            reasons.append(f"Biến động số lượng cảnh báo: {base_alerts} -> {cur_alerts}")

    return reasons


def _is_meaningful_scalar(val: Any) -> bool:
    if val is None:
        return False
    s = str(val).strip()
    return bool(s) and s.lower() not in _PLACEHOLDER_VALUES


def _is_nonempty_hash(val: Any) -> bool:
    if not _is_meaningful_scalar(val):
        return False
    return not is_empty_file_hash(str(val).strip().lower())


def _merge_pending_alert_snapshot(existing_snap: Any, new_rec: Dict[str, Any]) -> Dict[str, Any]:
    """Merge a newer alert into an already-queued snapshot for the same Finding without losing evidence."""
    merged = dict(new_rec)
    if not isinstance(existing_snap, dict):
        return merged

    # 1. primary_hash: newer non-empty hash always wins; otherwise preserve earlier non-empty hash
    new_hash = merged.get("primary_hash")
    old_hash = existing_snap.get("primary_hash")
    if not _is_nonempty_hash(new_hash):
        if _is_nonempty_hash(old_hash):
            merged["primary_hash"] = old_hash
        elif not _is_meaningful_scalar(new_hash) and _is_meaningful_scalar(old_hash):
            merged["primary_hash"] = old_hash

    # 2. file_hashes: union with newest first; avoid carrying over 0-byte hash when real hash exists
    new_hashes = [h for h in (merged.get("file_hashes") or []) if _is_meaningful_scalar(h)]
    old_hashes = [h for h in (existing_snap.get("file_hashes") or []) if _is_meaningful_scalar(h)]
    has_real_new_hash = any(_is_nonempty_hash(h) for h in new_hashes) or _is_nonempty_hash(merged.get("primary_hash"))
    if old_hashes:
        seen_low = {str(h).strip().lower() for h in new_hashes}
        combined_hashes = list(new_hashes)
        for h in old_hashes:
            hl = str(h).strip().lower()
            if has_real_new_hash and is_empty_file_hash(hl):
                continue
            if hl not in seen_low:
                seen_low.add(hl)
                combined_hashes.append(h)
        if combined_hashes:
            merged["file_hashes"] = combined_hashes

    if not _is_nonempty_hash(merged.get("primary_hash")):
        for h in (merged.get("file_hashes") or []):
            if _is_nonempty_hash(h):
                merged["primary_hash"] = h
                break

    # 3. Evidence scalars: fill only when missing/placeholder on the new alert
    for key in ("file_path", "encoded_payload"):
        if not _is_meaningful_scalar(merged.get(key)) and _is_meaningful_scalar(existing_snap.get(key)):
            merged[key] = existing_snap[key]

    # process_name / process_id: keep PID paired with its own process_name (avoid mismatched name+PID)
    new_proc_present = _is_meaningful_scalar(merged.get("process_name"))
    old_proc_present = _is_meaningful_scalar(existing_snap.get("process_name"))
    if not new_proc_present and old_proc_present:
        merged["process_name"] = existing_snap["process_name"]
        if not _is_meaningful_scalar(merged.get("process_id")) and _is_meaningful_scalar(existing_snap.get("process_id")):
            merged["process_id"] = existing_snap["process_id"]
    elif (
        not _is_meaningful_scalar(merged.get("process_id"))
        and _is_meaningful_scalar(existing_snap.get("process_id"))
        and (
            not new_proc_present
            or (
                old_proc_present
                and str(merged.get("process_name")).strip().lower()
                == str(existing_snap.get("process_name")).strip().lower()
            )
        )
    ):
        merged["process_id"] = existing_snap["process_id"]

    # 4. level: preserve higher severity level
    try:
        old_lvl = int(existing_snap.get("level", 0) or 0)
    except Exception:
        old_lvl = 0
    try:
        new_lvl = int(merged.get("level", 0) or 0)
    except Exception:
        new_lvl = 0
    if old_lvl > new_lvl:
        merged["level"] = old_lvl

    # 5. mitre / mitre_ids: union without losing earlier MITRE tags
    for mkey in ("mitre", "mitre_ids"):
        old_m = existing_snap.get(mkey)
        new_m = merged.get(mkey)
        if isinstance(old_m, list) and old_m:
            base_m = list(new_m) if isinstance(new_m, list) else []
            seen_m = {str(x).strip().upper() for x in base_m if str(x).strip()}
            for x in old_m:
                xu = str(x).strip().upper()
                if xu and xu not in seen_m:
                    seen_m.add(xu)
                    base_m.append(x)
            if base_m:
                merged[mkey] = base_m

    return merged


def _enqueue_pending_finding(
    case: Dict[str, Any],
    fnd: Dict[str, Any],
    rec: Dict[str, Any],
    ts: float,
    reason: str,
    is_malicious_redrop: bool,
    has_feature_growth: bool,
) -> bool:
    queue = case.setdefault("pending_finding_queue", [])
    queue_max = get_pending_finding_queue_max()
    score = (
        (1000 if (is_malicious_redrop or fnd.get("is_malicious_redrop")) else 0)
        + (500 if int(fnd.get("slm_calls", 0) or 0) == 0 else 0)
        + (int(fnd.get("max_level", 0) or 0) * 20)
        + (50 if (has_feature_growth or fnd.get("pending_mitre_refresh")) else 0)
    )
    fnd_id = fnd["id"]
    existing = next((q for q in queue if isinstance(q, dict) and q.get("finding_id") == fnd_id), None)
    enqueued = False

    if existing is not None:
        existing["priority"] = max(int(existing.get("priority", 0) or 0), score)
        existing["enqueued_ts"] = min(float(existing.get("enqueued_ts", ts) or ts), ts)
        existing["reason"] = reason or existing.get("reason") or "Tình tiết mới"
        existing["pending_mitre_refresh"] = bool(existing.get("pending_mitre_refresh") or fnd.get("pending_mitre_refresh"))
        existing["alert_snapshot"] = _merge_pending_alert_snapshot(existing.get("alert_snapshot"), rec)
        enqueued = True
    else:
        item = {
            "finding_id": fnd_id,
            "finding_key": fnd.get("finding_key"),
            "priority": score,
            "enqueued_ts": ts,
            "reason": reason or "Phân tích Finding mới",
            "pending_mitre_refresh": bool(fnd.get("pending_mitre_refresh")),
            "alert_snapshot": dict(rec),
        }
        if len(queue) < queue_max:
            queue.append(item)
            enqueued = True
        else:
            lowest = min(
                queue,
                key=lambda q: (int(q.get("priority", 0) or 0), -float(q.get("enqueued_ts", 0) or 0)),
            )
            if score > int(lowest.get("priority", 0) or 0):
                queue.remove(lowest)
                queue.append(item)
                enqueued = True

    if queue:
        queue.sort(key=lambda q: (-int(q.get("priority", 0) or 0), float(q.get("enqueued_ts", 0) or 0)))
        case["pending_slm_reason"] = queue[0].get("reason") or "Phân tích Finding tiếp theo"
    return enqueued


def ingest_alert_into_findings(
    case: dict,
    alert_rec: dict,
    ts: float,
    *,
    is_new_case: bool = False,
    is_malicious_redrop: bool = False,
    live_features_fn=None,
    format_ts_fn=None,
) -> dict:
    """Ingest one alert into the Case's Finding list, enforcing caps, fair projection, and priority queue."""
    fmt_ts = format_ts_fn or _default_format_ts
    feat_fn = live_features_fn or compute_case_features

    if not is_new_case and not case.get("findings") and case.get("incident_alerts"):
        ensure_case_findings(case, live_features_fn=feat_fn, format_ts_fn=fmt_ts)

    findings = case.setdefault("findings", [])
    case.setdefault("pending_finding_queue", [])
    case.setdefault("incident_alerts", [])

    domain = str(case.get("domain") or "").strip().upper()
    if not domain:
        src = str(case.get("src_ip") or "").strip().lower()
        domain = "NETWORK" if src and src not in _PLACEHOLDER_VALUES else "ENDPOINT"
        case["domain"] = domain

    rec = dict(alert_rec)
    rec.setdefault("note", "")
    rec.setdefault("tags", [])
    rec.setdefault("triage_status", "NEW")
    rec.setdefault("updated_at", None)
    rec.setdefault("captured_at", fmt_ts(ts))
    rec["captured_at_ts"] = ts

    finding_key, human_title, key_kind = derive_finding_key(domain, rec)
    rule_id = str(rec.get("rule_id") or "").strip()
    level = int(rec.get("level", 0) or 0)
    raw_hash = str(rec.get("primary_hash") or "").strip().lower()
    is_empty_hash = is_empty_file_hash(raw_hash)
    is_nonempty_hash = bool(raw_hash and raw_hash not in _PLACEHOLDER_VALUES and not is_empty_hash)
    file_path_norm = _extract_alert_file_path(rec)
    proc_base = _normalize_process_basename(rec.get("process_name"))
    encoded_payload = str(rec.get("encoded_payload") or "").strip()
    mitre_codes = _extract_mitre_codes(rec.get("mitre") or rec.get("mitre_ids"))

    fnd = next((f for f in findings if isinstance(f, dict) and f.get("finding_key") == finding_key), None)
    is_new_finding = fnd is None

    if is_new_finding:
        max_findings = get_max_findings_per_case()
        if len(findings) >= max_findings:
            _evict_finding_for_cap(case, max_findings)
        fnd_id = _next_finding_id(case)
        fnd = _new_finding_record(fnd_id, finding_key, key_kind, domain, human_title, ts, fmt_ts)
        findings.append(fnd)
    elif len(findings) == 1 and int(fnd.get("slm_calls", 0) or 0) == 0:
        ext_calls = int(case.get("slm_calls", 0) or 0)
        if ext_calls > 0:
            fnd["slm_calls"] = ext_calls
            ext_verdict = str(case.get("verdict") or "UNKNOWN").strip().upper()
            if ext_verdict in VERDICT_RANK and ext_verdict != "UNKNOWN" and str(fnd.get("verdict") or "UNKNOWN").upper() == "UNKNOWN":
                fnd["verdict"] = ext_verdict
                if not fnd.get("verdict_history"):
                    fnd["verdict_history"] = [ext_verdict]
            if not fnd.get("last_slm_features") and isinstance(case.get("last_slm_features"), dict) and case["last_slm_features"]:
                fnd["last_slm_features"] = dict(case["last_slm_features"])

    # Compute Finding-local novelty BEFORE mutating Finding metadata
    fnd_rules = fnd.setdefault("rule_ids", [])
    fnd_mitres = fnd.setdefault("seen_mitre_ids", [])
    fnd_alerts_existing = fnd.get("alerts") or []
    known_hashes = {
        str(h).strip().lower()
        for h in ([fnd.get("primary_hash")] + [a.get("primary_hash") for a in fnd_alerts_existing if isinstance(a, dict)])
        if h
    }
    known_procs = {
        p
        for p in ([_normalize_process_basename(fnd.get("process_name"))] + [
            _normalize_process_basename(a.get("process_name")) for a in fnd_alerts_existing if isinstance(a, dict)
        ])
        if p
    }
    known_payloads = {
        str(p).strip()
        for p in ([fnd.get("encoded_payload")] + [a.get("encoded_payload") for a in fnd_alerts_existing if isinstance(a, dict)])
        if p
    }

    has_new_rule = bool(not is_new_finding and rule_id and rule_id not in fnd_rules)
    has_new_mitre = bool(not is_new_finding and any(m not in fnd_mitres for m in mitre_codes))
    has_new_hash = bool(not is_new_finding and is_nonempty_hash and raw_hash not in known_hashes)
    has_new_proc = bool(not is_new_finding and proc_base and proc_base not in known_procs)
    has_new_payload = bool(not is_new_finding and encoded_payload and encoded_payload not in known_payloads)
    has_higher_level = bool(not is_new_finding and level > int(fnd.get("max_level", 0) or 0))

    # Update Finding counters and metadata
    fnd["alert_count"] = int(fnd.get("alert_count", 0) or 0) + 1
    fnd["last_alert_ts"] = ts
    fnd["updated_at"] = fmt_ts(ts)
    if level > int(fnd.get("max_level", 0) or 0):
        fnd["max_level"] = level
    if rule_id and rule_id not in fnd_rules:
        fnd_rules.append(rule_id)
    for m in mitre_codes:
        if m not in fnd_mitres:
            fnd_mitres.append(m)
    if file_path_norm and not fnd.get("file_path"):
        fnd["file_path"] = file_path_norm
    if is_nonempty_hash:
        fnd["primary_hash"] = raw_hash
    elif raw_hash and not fnd.get("primary_hash"):
        fnd["primary_hash"] = raw_hash
    if rec.get("process_name") and (not fnd.get("process_name") or has_new_proc):
        fnd["process_name"] = str(rec.get("process_name")).strip()
    if rec.get("process_id") and not fnd.get("process_id"):
        fnd["process_id"] = str(rec.get("process_id")).strip()
    if encoded_payload and not fnd.get("encoded_payload"):
        fnd["encoded_payload"] = encoded_payload

    if is_malicious_redrop:
        rec["is_malicious_redrop"] = True
        fnd["is_malicious_redrop"] = True
        fnd["redrop_count"] = int(fnd.get("redrop_count", 0) or 0) + 1

    rec["finding_id"] = fnd["id"]
    rec["finding_key"] = finding_key

    _append_bounded_finding_alert(fnd, rec, get_max_alerts_per_finding())

    # Update Case alert count & Fair Case Alert Projection
    case["alert_count"] = int(case.get("alert_count", 0) or 0) + 1
    case["last_alert_ts"] = ts
    case["updated_at"] = fmt_ts(ts)
    if level > int(case.get("max_level", 0) or 0):
        case["max_level"] = level
    _append_fair_case_alert_projection(case, rec, get_case_alert_projection_cap())

    # Update per-Finding and Case-level feature snapshots
    fnd["features"] = feat_fn(_finding_feature_view(case, fnd), src_ip=_scoped_src_ip(case, fnd), now_ts=ts)
    case["features"] = feat_fn(case, src_ip=case.get("src_ip") if domain == "NETWORK" else None, now_ts=ts)

    # Decision 4A empty-file rule: 0-byte FIM alert on an existing Case without execution or novelty isolates without SLM/queue
    is_empty_fim_suppressed = (
        not is_new_case
        and domain == "ENDPOINT"
        and key_kind == "EP_FILE"
        and is_empty_hash
        and not proc_base
        and not encoded_payload
        and not is_malicious_redrop
        and (is_new_finding or (not has_new_rule and not has_higher_level and not has_new_hash))
    )

    novelty_reasons: List[str] = []
    if not is_new_finding and not is_empty_fim_suppressed:
        if is_malicious_redrop:
            short_fp = (file_path_norm or "unknown").rsplit("/", 1)[-1]
            novelty_reasons.append(f"Tái xuất hiện tệp độc hại đã bị cách ly ({short_fp})")
        if has_new_rule:
            novelty_reasons.append(f"Rule mới ({rule_id})")
        if has_new_mitre:
            novelty_reasons.append(f"MITRE mới ({','.join(mitre_codes)})")
        if has_new_hash:
            novelty_reasons.append(f"Hash mới ({raw_hash[:12]}...)")
        if has_new_proc:
            novelty_reasons.append(f"Tiến trình mới ({proc_base})")
        if has_new_payload:
            novelty_reasons.append("Payload mã hóa mới")
        if has_higher_level:
            novelty_reasons.append(f"Mức độ tăng lên level {level}")

    feature_growth_reasons: List[str] = []
    max_reanalyses = _get_max_feature_reanalyses()
    reanalysis_count = int(fnd.get("feature_reanalysis_count", 0) or 0)
    already_queued_refresh = bool(fnd.get("pending_mitre_refresh"))
    is_coalescing = bool(case.get("is_coalescing"))
    is_analyzing = bool(case.get("is_analyzing"))
    if (
        not is_new_case
        and not is_new_finding
        and not is_empty_fim_suppressed
        and not is_coalescing
        and (reanalysis_count < max_reanalyses or (already_queued_refresh and is_analyzing))
    ):
        feature_growth_reasons = _compute_finding_feature_growth(fnd, domain, is_analyzing)

    if feature_growth_reasons:
        novelty_reasons.extend(feature_growth_reasons)
        fnd["pending_mitre_refresh"] = True
        if not already_queued_refresh and reanalysis_count < max_reanalyses:
            fnd["feature_reanalysis_count"] = reanalysis_count + 1

    should_call_slm = False
    queued = False
    slm_reason = "Alert trùng lặp cùng loại — chỉ tăng bộ đếm"
    has_zero_slm = int(fnd.get("slm_calls", 0) or 0) == 0

    if is_empty_fim_suppressed:
        should_call_slm = False
        queued = False
        slm_reason = "Tệp FIM 0-byte rỗng chưa có tiến trình/mã băm mới — chỉ ghi nhận Finding"
    elif is_new_case:
        should_call_slm = True
        queued = False
        slm_reason = "Alert đầu tiên mở Case"
        case["active_finding_id"] = fnd["id"]
    elif is_analyzing:
        should_call_slm = False
        is_active_finding = fnd["id"] == case.get("active_finding_id")
        same_finding_coalescing = bool(
            is_coalescing
            and not is_new_finding
            and not is_malicious_redrop
            and (is_active_finding or (case.get("active_finding_id") is None and findings and fnd is findings[0]))
        )
        if same_finding_coalescing:
            slm_reason = "Đang gom nhóm Run #1 cho cùng Finding — bỏ qua xếp hàng trùng"
        elif is_new_finding or (has_zero_slm and not is_active_finding) or novelty_reasons:
            q_reason = (
                "Tình tiết mới: " + ", ".join(novelty_reasons)
                if novelty_reasons
                else f"Finding mới chưa phân tích ({fnd['id']})"
            )
            queued = _enqueue_pending_finding(
                case,
                fnd,
                rec,
                ts,
                q_reason,
                is_malicious_redrop=bool(is_malicious_redrop),
                has_feature_growth=bool(feature_growth_reasons),
            )
            slm_reason = "Case đang được SLM phân tích — đã xếp hàng Finding" if queued else "Hàng đợi Finding đầy — không đủ ưu tiên thay thế"
        else:
            slm_reason = "Case đang được SLM phân tích ở luồng khác — gộp vào Finding hiện tại"
    elif has_zero_slm or is_new_finding:
        should_call_slm = True
        slm_reason = "Finding mới hoặc chưa có kết quả SLM — kích hoạt phân tích"
        case["active_finding_id"] = fnd["id"]
    elif novelty_reasons:
        should_call_slm = True
        slm_reason = "Tình tiết mới: " + ", ".join(novelty_reasons)
        case["active_finding_id"] = fnd["id"]
    elif str(fnd.get("verdict", "")).upper() in ("UNKNOWN", "SUSPICIOUS"):
        burst_win = _get_burst_window_seconds()
        burst_thresh = _get_burst_threshold()
        burst_cd = _get_burst_cooldown_seconds()
        recent_burst_count = sum(
            1 for a in (fnd.get("alerts") or [])
            if isinstance(a, dict) and (ts - float(a.get("captured_at_ts", 0) or 0)) <= burst_win
        )
        last_burst_ts = float(fnd.get("last_burst_slm_ts", 0) or 0)
        if recent_burst_count >= burst_thresh and (ts - last_burst_ts) >= burst_cd:
            should_call_slm = True
            slm_reason = f"Đột biến tần suất ({recent_burst_count} alerts trong {burst_win}s)"
            fnd["last_burst_slm_ts"] = ts
            case["active_finding_id"] = fnd["id"]

    return {
        "case": case,
        "finding": fnd,
        "finding_id": fnd["id"],
        "finding_key": finding_key,
        "alert_id": rec.get("alert_id"),
        "alert_rec": rec,
        "is_new_finding": is_new_finding,
        "is_malicious_redrop": bool(is_malicious_redrop),
        "should_call_slm": should_call_slm,
        "queued": queued,
        "reason": slm_reason,
    }


def dequeue_next_pending_finding(case: dict) -> Optional[dict]:
    """Pop the highest-priority pending Finding item and mirror remaining head into pending_slm_reason."""
    queue = case.get("pending_finding_queue")
    if not isinstance(queue, list) or not queue:
        case.pop("pending_slm_reason", None)
        return None
    queue.sort(key=lambda q: (-int(q.get("priority", 0) or 0), float(q.get("enqueued_ts", 0) or 0)))
    nxt = queue.pop(0)
    if queue:
        case["pending_slm_reason"] = queue[0].get("reason") or "Phân tích Finding tiếp theo"
    else:
        case.pop("pending_slm_reason", None)
    return nxt


def _find_matching_alert(
    alerts: List[Dict[str, Any]],
    alert_id: Optional[str] = None,
    file_path: Optional[str] = None,
    primary_hash: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    clean_aid = str(alert_id or "").strip()
    if clean_aid:
        for a in reversed(alerts):
            if isinstance(a, dict) and str(a.get("alert_id") or "").strip() == clean_aid:
                return a

    fp_low = _normalize_file_path(file_path)
    hash_low = str(primary_hash or "").strip().lower()
    if not fp_low and not hash_low:
        return None

    for a in reversed(alerts):
        if not isinstance(a, dict):
            continue
        a_fp = _extract_alert_file_path(a)
        a_hash = str(a.get("primary_hash") or "").strip().lower()
        if fp_low and hash_low and a_fp == fp_low and a_hash == hash_low:
            return a
    for a in reversed(alerts):
        if not isinstance(a, dict):
            continue
        a_fp = _extract_alert_file_path(a)
        a_hash = str(a.get("primary_hash") or "").strip().lower()
        if (hash_low and a_hash == hash_low) or (fp_low and a_fp == fp_low):
            return a
    return None


def _is_finding_analyzed(fnd: Dict[str, Any]) -> bool:
    return (
        int(fnd.get("slm_calls", 0) or 0) > 0
        or bool(fnd.get("verdict_history"))
        or str(fnd.get("verdict") or "UNKNOWN").strip().upper() != "UNKNOWN"
    )


def _rollup_findings_onto_case(
    case: Dict[str, Any],
    ts: float,
    fmt_ts: Callable[[float], str],
    feat_fn: Callable[..., Dict[str, Any]],
) -> None:
    findings = [f for f in (case.get("findings") or []) if isinstance(f, dict)]
    analyzed = [f for f in findings if _is_finding_analyzed(f)]

    # 1. Verdict & verdict_history rollup
    if analyzed:
        case["verdict"] = _compute_worst_verdict([str(f.get("verdict") or "UNKNOWN") for f in analyzed])
        case["verdict_history"] = [str(f.get("verdict") or "UNKNOWN").strip().upper() for f in analyzed]
    else:
        case["verdict"] = "UNKNOWN"
        case["verdict_history"] = []

    # 2. MITRE tags & seen_mitre_ids strictly excluding FALSE POSITIVE Findings
    rolled_tags: List[str] = []
    rolled_ids: List[str] = []
    for f in findings:
        f_verdict = str(f.get("verdict") or "UNKNOWN").strip().upper()
        if f_verdict == "FALSE POSITIVE":
            continue
        _merge_mitre_tags(rolled_tags, rolled_ids, f.get("mitre_tags") or [])
        # Include rule-native non-100101 MITRE IDs from non-FP Findings
        native_codes = []
        for a in (f.get("alerts") or []):
            if not isinstance(a, dict) or str(a.get("rule_id") or "").strip() == "100101":
                continue
            raw_m = a.get("mitre") or a.get("mitre_ids")
            if raw_m:
                native_codes.extend(_extract_mitre_codes(raw_m))
        if native_codes:
            _merge_mitre_tags(rolled_tags, rolled_ids, extract_mitre_tags("", alert_mitre=native_codes))
        elif f.get("seen_mitre_ids"):
            for code in _extract_mitre_codes(f.get("seen_mitre_ids")):
                if code not in rolled_ids and str(f.get("finding_key") or "") != "NET_FW:100101":
                    rolled_ids.append(code)

    case["mitre_tags"] = rolled_tags
    case["seen_mitre_ids"] = rolled_ids

    # 3. TI union prioritizing higher-severity Findings, capped at 20
    ordered_for_ti = sorted(
        findings,
        key=lambda f: (
            -VERDICT_RANK.get(str(f.get("verdict") or "UNKNOWN").strip().upper(), 2),
            -int(f.get("max_level", 0) or 0),
        ),
    )
    ti_entries: List[str] = []
    seen_ti = set()
    for f in ordered_for_ti:
        raw_entries = f.get("ti_entries") or _split_dedup_ti(f.get("ti_summary"))
        for entry in raw_entries:
            clean = str(entry or "").strip()
            if clean and clean not in seen_ti:
                seen_ti.add(clean)
                ti_entries.append(clean)
                if len(ti_entries) >= 20:
                    break
        if len(ti_entries) >= 20:
            break
    case["ti_entries"] = ti_entries
    case["ti_summary"] = " | ".join(ti_entries) if ti_entries else None

    # 4. Case-level aggregated features
    domain = str(case.get("domain") or "ENDPOINT").strip().upper()
    case["features"] = feat_fn(case, src_ip=case.get("src_ip") if domain == "NETWORK" else None, now_ts=ts)
    case["last_slm_features"] = _extract_feature_snapshot(case)

    # Propagate crosscheck warning if any active high-severity Finding carries one
    warnings = [
        str(f.get("feature_crosscheck_warning") or "").strip()
        for f in ordered_for_ti
        if f.get("feature_crosscheck_warning")
    ]
    if warnings:
        case["feature_crosscheck_warning"] = warnings[0]
    else:
        case.pop("feature_crosscheck_warning", None)

    # 5. Summary rollup (single verbatim vs multi-Finding digest)
    if not analyzed:
        case["summary"] = ""
        case["summary_verdict_rank"] = 0
    elif len(analyzed) == 1:
        only_f = analyzed[0]
        case["summary"] = str(only_f.get("summary") or "")
        case["summary_verdict_rank"] = (
            VERDICT_RANK.get(str(only_f.get("verdict") or "UNKNOWN").strip().upper(), 0)
            if case["summary"]
            else 0
        )
    else:
        ranked = sorted(
            analyzed,
            key=lambda f: (
                -VERDICT_RANK.get(str(f.get("verdict") or "UNKNOWN").strip().upper(), 2),
                -int(bool(str(f.get("summary") or "").strip())),
                -int(f.get("max_level", 0) or 0),
                -int(f.get("alert_count", 0) or 0),
                -float(f.get("analyzed_at_ts") or f.get("last_alert_ts") or 0.0),
            ),
        )
        primary_summary = str(ranked[0].get("summary") or "").strip()
        digest_lines = []
        for f in ranked:
            f_verdict = str(f.get("verdict") or "UNKNOWN").strip().upper()
            mitre_list = _extract_mitre_codes(f.get("seen_mitre_ids") or f.get("mitre_tags") or [])
            mitre_disp = ",".join(mitre_list) if mitre_list else "N/A"
            f_title = str(f.get("title") or f.get("finding_key") or f.get("id") or "").strip()
            f_alerts = int(f.get("alert_count", 0) or len(f.get("alerts") or []) or 0)
            digest_lines.append(f"[{f['id']}] [{f_verdict}] [{mitre_disp}] {f_title} ({f_alerts} alerts)")
        header = f"Tổng hợp các Finding trong Case ({len(analyzed)} Findings):\n" + "\n".join(digest_lines)
        if primary_summary:
            case["summary"] = f"{primary_summary}\n\n{header}"
        else:
            case["summary"] = header
        case["summary_verdict_rank"] = VERDICT_RANK.get(str(case["verdict"]).upper(), 0)

    case["updated_at"] = fmt_ts(ts)


def record_finding_analysis(
    case: dict,
    finding_id: str,
    analysis_result: dict,
    *,
    now_ts: Optional[float] = None,
    format_ts_fn=None,
    live_features_fn=None,
) -> dict:
    """Record one SLM analysis result onto the target Finding and deterministically roll up onto the Case."""
    fmt_ts = format_ts_fn or _default_format_ts
    feat_fn = live_features_fn or compute_case_features
    ts = float(now_ts) if now_ts is not None else time.time()

    if not case.get("findings"):
        ensure_case_findings(case, live_features_fn=feat_fn, format_ts_fn=fmt_ts)

    findings = case.setdefault("findings", [])
    fnd = next((f for f in findings if isinstance(f, dict) and f.get("id") == finding_id), None)
    if fnd is None:
        return {"case": case, "finding": None, "finding_id": finding_id}

    res = analysis_result or {}
    if bool(res.get("reset_case_replay")):
        case["analysis_history"] = []
        case["verdict_history"] = []
        case["ti_entries"] = []
        case["ti_summary"] = None
        case["summary"] = ""
        case["summary_verdict_rank"] = 0
        case["mitre_tags"] = []
        case["seen_mitre_ids"] = []
        for item in findings:
            if isinstance(item, dict):
                item["verdict_history"] = []
                item["verdict"] = "UNKNOWN"
                item["slm_calls"] = 0
                item["summary"] = ""
                item["summary_verdict_rank"] = 0
                item["ti_entries"] = []
                item["ti_summary"] = None
                item["analysis_history"] = []
                item["feature_reanalysis_count"] = 0
                item["last_slm_features"] = {}
                item["feature_crosscheck_warning"] = None
                item["mitre_tags"] = []
                item["seen_mitre_ids"] = []

    case["is_analyzing"] = False
    case.pop("analyzing_since_ts", None)
    if case.get("active_finding_id") == fnd["id"]:
        case.pop("active_finding_id", None)
    case["slm_calls"] = int(case.get("slm_calls", 0) or 0) + 1

    fnd["slm_calls"] = int(fnd.get("slm_calls", 0) or 0) + 1
    fnd["updated_at"] = fmt_ts(ts)
    fnd["analyzed_at_ts"] = ts
    fnd["pending_mitre_refresh"] = False

    norm_verdict = str(res.get("verdict") or "UNKNOWN").strip().upper()
    if norm_verdict not in VERDICT_RANK:
        norm_verdict = "UNKNOWN"

    reset_vh = bool(res.get("reset_verdict_history"))
    reset_mt = bool(res.get("reset_mitre_tags"))
    if reset_vh:
        fnd["verdict_history"] = [norm_verdict]
        fnd["analysis_history"] = []
        fnd["ti_entries"] = []
        fnd["ti_summary"] = None
        fnd["summary"] = ""
        fnd["summary_verdict_rank"] = 0
        fnd["feature_reanalysis_count"] = 0
        fnd["last_slm_features"] = {}
        fnd["feature_crosscheck_warning"] = None
    else:
        fnd.setdefault("verdict_history", []).append(norm_verdict)
        if "summary_verdict_rank" not in fnd:
            existing_v = str(fnd.get("verdict") or "").strip().upper()
            fnd["summary_verdict_rank"] = VERDICT_RANK.get(existing_v, 0) if fnd.get("summary") else 0
        if "ti_entries" not in fnd:
            fnd["ti_entries"] = _split_dedup_ti(fnd.get("ti_summary"))

    fnd["verdict"] = _compute_worst_verdict(fnd["verdict_history"])

    if reset_vh or reset_mt:
        fnd["mitre_tags"] = []
        fnd["seen_mitre_ids"] = []
        preserved_raw: List[Any] = []
        for a in (fnd.get("alerts") or []):
            if not isinstance(a, dict) or str(a.get("rule_id") or "").strip() == "100101":
                continue
            raw_m = a.get("mitre") or a.get("mitre_ids")
            if isinstance(raw_m, list):
                preserved_raw.extend(raw_m)
            elif raw_m:
                preserved_raw.append(raw_m)
        if preserved_raw:
            preserved_tags = extract_mitre_tags("", alert_mitre=preserved_raw)
            _merge_mitre_tags(fnd["mitre_tags"], fnd["seen_mitre_ids"], preserved_tags)

    _merge_mitre_tags(
        fnd.setdefault("mitre_tags", []),
        fnd.setdefault("seen_mitre_ids", []),
        res.get("mitre_tags"),
    )

    single_ti_parts = _split_dedup_ti(res.get("ti_summary"))
    clean_single_ti = " | ".join(single_ti_parts)
    fnd_ti_entries = fnd.setdefault("ti_entries", [])
    for part in single_ti_parts:
        if part not in fnd_ti_entries:
            fnd_ti_entries.append(part)
    if len(fnd_ti_entries) > 20:
        del fnd_ti_entries[:-20]
    fnd["ti_summary"] = " | ".join(fnd_ti_entries) if fnd_ti_entries else None

    summary_text = str(res.get("summary_text") if res.get("summary_text") is not None else (res.get("summary") or ""))
    new_rank = VERDICT_RANK.get(norm_verdict, 0)
    cur_rank = int(fnd.get("summary_verdict_rank", 0) or 0)
    if summary_text and (not fnd.get("summary") or new_rank >= cur_rank):
        fnd["summary"] = summary_text
        fnd["summary_verdict_rank"] = new_rank

    alert_id = res.get("alert_id")
    file_path = res.get("file_path")
    primary_hash = res.get("primary_hash")
    process_name = res.get("process_name")
    alert_title = res.get("alert_title")
    endpoint_response = res.get("endpoint_response")

    fnd_hist = fnd.setdefault("analysis_history", [])
    hist_entry = {
        "seq": len(fnd_hist) + 1,
        "finding_id": fnd["id"],
        "finding_key": fnd.get("finding_key"),
        "time": fmt_ts(ts),
        "ts": ts,
        "alert_id": str(alert_id or "").strip(),
        "title": str(alert_title or fnd.get("title") or "").strip(),
        "file_path": str(file_path or "").strip(),
        "primary_hash": str(primary_hash or "").strip().lower(),
        "process_name": str(process_name or "").strip(),
        "verdict": norm_verdict,
        "ti_summary": clean_single_ti,
        "endpoint_response": str(endpoint_response or "").strip(),
        "summary": summary_text,
    }
    fnd_hist.append(hist_entry)
    if len(fnd_hist) > 20:
        del fnd_hist[:-20]

    case_hist = case.setdefault("analysis_history", [])
    case_hist_entry = dict(hist_entry)
    case_hist_entry["seq"] = len(case_hist) + 1
    case_hist.append(case_hist_entry)
    if len(case_hist) > 20:
        del case_hist[:-20]

    # Stamp matching alerts in BOTH finding["alerts"] and case["incident_alerts"]
    stamped_objs = set()
    for alert_list in (fnd.get("alerts") or [], case.get("incident_alerts") or []):
        matched = _find_matching_alert(
            alert_list,
            alert_id=alert_id,
            file_path=file_path,
            primary_hash=primary_hash,
        )
        if isinstance(matched, dict) and id(matched) not in stamped_objs:
            stamped_objs.add(id(matched))
            matched["ai_verdict"] = norm_verdict
            matched["ai_ti_summary"] = clean_single_ti
            matched["ai_analyzed_at"] = fmt_ts(ts)
            matched["finding_id"] = fnd["id"]
            matched["finding_key"] = fnd.get("finding_key")

    actions = case.setdefault("actions_taken", [])
    if bool(res.get("has_blocked_ip")) and case.get("src_ip") and str(case["src_ip"]).lower() not in _PLACEHOLDER_VALUES:
        act_str = f"pfSense Block IP {case['src_ip']}"
        if act_str not in actions:
            actions.append(act_str)
    if endpoint_response and endpoint_response not in actions:
        actions.append(endpoint_response)

    fnd["features"] = feat_fn(_finding_feature_view(case, fnd), src_ip=_scoped_src_ip(case, fnd), now_ts=ts)
    fnd["last_slm_features"] = _extract_feature_snapshot(fnd)

    crosscheck_warning = res.get("crosscheck_warning")
    if crosscheck_warning:
        fnd["feature_crosscheck_warning"] = str(crosscheck_warning).strip()
    elif crosscheck_warning == "":
        fnd["feature_crosscheck_warning"] = None

    _rollup_findings_onto_case(case, ts, fmt_ts, feat_fn)
    return {"case": case, "finding": fnd, "finding_id": fnd["id"]}


def ensure_case_findings(
    case: dict,
    *,
    live_features_fn=None,
    format_ts_fn=None,
) -> dict:
    """Idempotently backfill Findings on a legacy Case from its incident_alerts and metadata."""
    fmt_ts = format_ts_fn or _default_format_ts
    feat_fn = live_features_fn or compute_case_features

    case.setdefault("pending_finding_queue", [])
    existing = case.get("findings")
    if isinstance(existing, list) and existing:
        max_seq = int(case.get("next_finding_seq", 0) or 0)
        for f in existing:
            if not isinstance(f, dict):
                continue
            fid = str(f.get("id") or "")
            if "-" in fid and fid.rsplit("-", 1)[-1].isdigit():
                max_seq = max(max_seq, int(fid.rsplit("-", 1)[-1]))
            f.setdefault("rule_ids", [])
            f.setdefault("mitre_tags", [])
            f.setdefault("seen_mitre_ids", [])
            f.setdefault("ti_entries", _split_dedup_ti(f.get("ti_summary")))
            f.setdefault("verdict", "UNKNOWN")
            f.setdefault("verdict_history", [])
            f.setdefault("analysis_history", [])
            f.setdefault("alerts", [])
            if not isinstance(f.get("features"), dict) or not f.get("features"):
                ref_ts = float(f.get("last_alert_ts") or case.get("last_alert_ts") or time.time())
                f["features"] = feat_fn(_finding_feature_view(case, f), src_ip=_scoped_src_ip(case, f), now_ts=ref_ts)
        case["next_finding_seq"] = max_seq
        return case

    case["findings"] = []
    case["next_finding_seq"] = 0
    inc_alerts = [a for a in (case.get("incident_alerts") or []) if isinstance(a, dict)]
    if not inc_alerts:
        return case

    domain = str(case.get("domain") or "").strip().upper()
    if not domain:
        src = str(case.get("src_ip") or "").strip().lower()
        domain = "NETWORK" if src and src not in _PLACEHOLDER_VALUES else "ENDPOINT"

    max_alerts = get_max_alerts_per_finding()
    max_findings = get_max_findings_per_case()
    by_key: Dict[str, Dict[str, Any]] = {}

    for raw_alert in inc_alerts:
        a_ts = float(raw_alert.get("captured_at_ts") or raw_alert.get("ts") or case.get("created_at_ts") or time.time())
        finding_key, human_title, key_kind = derive_finding_key(domain, raw_alert)
        fnd = by_key.get(finding_key)
        if fnd is None:
            if len(case["findings"]) >= max_findings:
                _evict_finding_for_cap(case, max_findings)
                by_key = {f["finding_key"]: f for f in case["findings"] if isinstance(f, dict)}
            fnd_id = _next_finding_id(case)
            fnd = _new_finding_record(fnd_id, finding_key, key_kind, domain, human_title, a_ts, fmt_ts)
            case["findings"].append(fnd)
            by_key[finding_key] = fnd

        raw_alert["finding_id"] = fnd["id"]
        raw_alert["finding_key"] = finding_key

        rid = str(raw_alert.get("rule_id") or "").strip()
        lvl = int(raw_alert.get("level", 0) or 0)
        fnd["alert_count"] = int(fnd.get("alert_count", 0) or 0) + 1
        fnd["last_alert_ts"] = max(float(fnd.get("last_alert_ts", 0) or 0), a_ts)
        fnd["created_at_ts"] = min(float(fnd.get("created_at_ts", a_ts) or a_ts), a_ts)
        fnd["updated_at"] = fmt_ts(fnd["last_alert_ts"])
        if lvl > int(fnd.get("max_level", 0) or 0):
            fnd["max_level"] = lvl
        if rid and rid not in fnd["rule_ids"]:
            fnd["rule_ids"].append(rid)
        for m in _extract_mitre_codes(raw_alert.get("mitre") or raw_alert.get("mitre_ids")):
            if m not in fnd["seen_mitre_ids"]:
                fnd["seen_mitre_ids"].append(m)

        fp = _extract_alert_file_path(raw_alert)
        if fp and not fnd.get("file_path"):
            fnd["file_path"] = fp
        ph = str(raw_alert.get("primary_hash") or "").strip().lower()
        if ph and ph not in _PLACEHOLDER_VALUES and (not is_empty_file_hash(ph) or not fnd.get("primary_hash")):
            fnd["primary_hash"] = ph
        if raw_alert.get("process_name") and not fnd.get("process_name"):
            fnd["process_name"] = str(raw_alert.get("process_name")).strip()
        if raw_alert.get("process_id") and not fnd.get("process_id"):
            fnd["process_id"] = str(raw_alert.get("process_id")).strip()
        if raw_alert.get("encoded_payload") and not fnd.get("encoded_payload"):
            fnd["encoded_payload"] = str(raw_alert.get("encoded_payload")).strip()

        ai_v = str(raw_alert.get("ai_verdict") or "").strip().upper()
        if ai_v in VERDICT_RANK:
            fnd["verdict_history"].append(ai_v)
            fnd["verdict"] = _compute_worst_verdict(fnd["verdict_history"])
            fnd["slm_calls"] = max(1, int(fnd.get("slm_calls", 0) or 0))
            if raw_alert.get("ai_ti_summary"):
                for part in _split_dedup_ti(raw_alert.get("ai_ti_summary")):
                    if part not in fnd["ti_entries"]:
                        fnd["ti_entries"].append(part)
                fnd["ti_summary"] = " | ".join(fnd["ti_entries"])

        _append_bounded_finding_alert(fnd, raw_alert, max_alerts)

    for fnd in case["findings"]:
        ref_ts = float(fnd.get("last_alert_ts") or case.get("last_alert_ts") or time.time())
        fnd["features"] = feat_fn(_finding_feature_view(case, fnd), src_ip=_scoped_src_ip(case, fnd), now_ts=ref_ts)

    # Map legacy Case-level verdict / MITRE / summary / slm_calls onto primary Finding
    legacy_calls = int(case.get("slm_calls", 0) or 0)
    legacy_verdict = str(case.get("verdict") or "UNKNOWN").strip().upper()
    legacy_summary = str(case.get("summary") or "")
    has_legacy_analysis = legacy_calls > 0 or bool(legacy_summary) or legacy_verdict != "UNKNOWN"
    if has_legacy_analysis and case["findings"]:
        hist = case.get("analysis_history") or []
        last_hist = hist[-1] if hist and isinstance(hist[-1], dict) else {}
        primary = None
        if last_hist:
            for f in case["findings"]:
                if _find_matching_alert(
                    f.get("alerts") or [],
                    alert_id=last_hist.get("alert_id"),
                    file_path=last_hist.get("file_path"),
                    primary_hash=last_hist.get("primary_hash"),
                ):
                    primary = f
                    break
        if primary is None:
            primary = max(
                case["findings"],
                key=lambda f: (
                    1 if str(f.get("verdict") or "").upper() == legacy_verdict and legacy_verdict != "UNKNOWN" else 0,
                    1 if (f.get("finding_key") != "NET_FW:100101" and int(f.get("max_level", 0) or 0) >= 10) else 0,
                    int(f.get("max_level", 0) or 0),
                    int(f.get("alert_count", 0) or 0),
                ),
            )
        primary["slm_calls"] = max(1, legacy_calls, int(primary.get("slm_calls", 0) or 0))
        if legacy_verdict in VERDICT_RANK:
            primary["verdict"] = legacy_verdict
            if not primary["verdict_history"]:
                primary["verdict_history"] = list(case.get("verdict_history") or [legacy_verdict])
        _merge_mitre_tags(primary["mitre_tags"], primary["seen_mitre_ids"], case.get("mitre_tags") or [])
        for code in _extract_mitre_codes(case.get("seen_mitre_ids") or []):
            if code not in primary["seen_mitre_ids"]:
                primary["seen_mitre_ids"].append(code)
        for part in (case.get("ti_entries") or _split_dedup_ti(case.get("ti_summary"))):
            if part not in primary["ti_entries"]:
                primary["ti_entries"].append(part)
        primary["ti_summary"] = " | ".join(primary["ti_entries"]) if primary["ti_entries"] else primary.get("ti_summary")
        if legacy_summary and not primary.get("summary"):
            primary["summary"] = legacy_summary
            primary["summary_verdict_rank"] = int(
                case.get("summary_verdict_rank") or VERDICT_RANK.get(legacy_verdict, 0)
            )
        if hist and not primary["analysis_history"]:
            primary["analysis_history"] = [dict(h, finding_id=primary["id"], finding_key=primary["finding_key"]) for h in hist if isinstance(h, dict)]
        primary["last_slm_features"] = dict(case.get("last_slm_features") or primary["features"])
        primary["analyzed_at_ts"] = primary.get("last_alert_ts")

    rollup_ts = float(case.get("last_alert_ts") or time.time())
    _rollup_findings_onto_case(case, rollup_ts, fmt_ts, feat_fn)
    return case


def _select_representative_alert(case: Dict[str, Any], fnd: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    alerts = [a for a in (fnd.get("alerts") or []) if isinstance(a, dict)]
    if not alerts:
        fnd_id = fnd.get("id")
        alerts = [
            a for a in (case.get("incident_alerts") or [])
            if isinstance(a, dict) and a.get("finding_id") == fnd_id
        ]
    if not alerts:
        return None

    def _has_nonempty_hash(a: Dict[str, Any]) -> bool:
        h = str(a.get("primary_hash") or "").strip().lower()
        return bool(h and h not in _PLACEHOLDER_VALUES and not is_empty_file_hash(h))

    def _has_exec(a: Dict[str, Any]) -> bool:
        return bool(_normalize_process_basename(a.get("process_name")) or str(a.get("encoded_payload") or "").strip())

    rep: Optional[Dict[str, Any]] = None
    for a in reversed(alerts):
        if _has_nonempty_hash(a) and _has_exec(a):
            rep = a
            break
    if rep is None:
        for a in reversed(alerts):
            if _has_nonempty_hash(a):
                rep = a
                break
    if rep is None:
        for a in reversed(alerts):
            if _has_exec(a):
                rep = a
                break
    if rep is None:
        rep = alerts[-1]

    if len(alerts) == 1:
        return dict(rep)

    evidence_acc: Optional[Dict[str, Any]] = None
    for a in alerts:
        if a is rep:
            continue
        evidence_acc = dict(a) if evidence_acc is None else _merge_pending_alert_snapshot(evidence_acc, a)
    return _merge_pending_alert_snapshot(evidence_acc, rep) if evidence_acc is not None else dict(rep)


def select_findings_for_replay(
    case: dict,
    finding_id: Optional[str] = None,
    max_findings: Optional[int] = None,
) -> List[dict]:
    """Select prioritized Finding(s) and their richest representative Alert for read-only Replay."""
    if not case.get("findings") and case.get("incident_alerts"):
        ensure_case_findings(case)

    findings = [f for f in (case.get("findings") or []) if isinstance(f, dict)]
    if not findings:
        return []

    if finding_id is not None:
        target = next((f for f in findings if f.get("id") == finding_id), None)
        chosen = [target] if target is not None else []
    else:
        cap = max_findings if max_findings is not None else get_case_replay_max_findings()
        cap = max(1, int(cap))
        chosen = sorted(
            findings,
            key=lambda f: (
                -VERDICT_RANK.get(str(f.get("verdict") or "UNKNOWN").strip().upper(), 2),
                -int(f.get("max_level", 0) or 0),
                -float(f.get("last_alert_ts") or f.get("created_at_ts") or 0.0),
                -int(f.get("alert_count", 0) or 0),
            ),
        )[:cap]

    result: List[dict] = []
    for f in chosen:
        rep_alert = _select_representative_alert(case, f)
        result.append({
            "finding": f,
            "finding_id": f.get("id"),
            "finding_key": f.get("finding_key"),
            "title": f.get("title"),
            "verdict": f.get("verdict", "UNKNOWN"),
            "max_level": int(f.get("max_level", 0) or 0),
            "alert": rep_alert,
            "alert_snapshot": dict(rep_alert) if isinstance(rep_alert, dict) else None,
        })
    return result
