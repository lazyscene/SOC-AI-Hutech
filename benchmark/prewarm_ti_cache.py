"""Pre-warm Threat Intelligence benchmark cache cleanly before --ti-offline runs."""

import argparse
import os
import re
import sys
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

from benchmark.common import BENCHMARK_DIR, read_jsonl, setup_agent_imports

setup_agent_imports()

from core.models import is_empty_file_hash, normalize_hash  # noqa: E402
from core.network_utils import is_private_ip, is_valid_ip  # noqa: E402
import tools.threat_intel_tools as ti_tools  # noqa: E402

_HEX_HASH_RE = re.compile(r"\b(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b")


def _add_hash(raw_val: Any, seen: set, out: List[str]) -> None:
    norm = normalize_hash(raw_val)
    if not norm or is_empty_file_hash(norm) or norm in seen:
        return
    seen.add(norm)
    out.append(norm)


def _add_public_ip(raw_val: Any, seen: set, out: List[str]) -> None:
    clean = str(raw_val or "").strip()
    if not clean or not is_valid_ip(clean) or is_private_ip(clean) or clean in seen:
        return
    seen.add(clean)
    out.append(clean)


def extract_unique_iocs(records: Iterable[Dict[str, Any]]) -> Tuple[List[str], List[str]]:
    """Extract deduplicated valid file hashes and public IPs from benchmark JSONL records."""
    hashes: List[str] = []
    public_ips: List[str] = []
    seen_hashes = set()
    seen_ips = set()

    for row in records:
        if not isinstance(row, dict):
            continue
        raw_alert = row.get("raw_alert") if isinstance(row.get("raw_alert"), dict) else row
        syscheck = raw_alert.get("syscheck") if isinstance(raw_alert.get("syscheck"), dict) else {}
        data = raw_alert.get("data") if isinstance(raw_alert.get("data"), dict) else {}
        win_ev = (data.get("win") or {}).get("eventdata") if isinstance(data.get("win"), dict) else {}

        for field in ("sha256_after", "md5_after", "sha1_after"):
            _add_hash(syscheck.get(field), seen_hashes, hashes)
        _add_hash(raw_alert.get("primary_hash"), seen_hashes, hashes)
        for item in (raw_alert.get("file_hashes") or []):
            _add_hash(item, seen_hashes, hashes)

        if isinstance(win_ev, dict) and win_ev.get("hashes"):
            for token in _HEX_HASH_RE.findall(str(win_ev.get("hashes"))):
                _add_hash(token, seen_hashes, hashes)

        for ip_candidate in (
            data.get("srcip"),
            data.get("src_ip"),
            data.get("dstip"),
            data.get("dest_ip"),
            raw_alert.get("src_ip"),
            raw_alert.get("dest_ip"),
            raw_alert.get("victim_ip"),
        ):
            _add_public_ip(ip_candidate, seen_ips, public_ips)

    return hashes, public_ips


def _load_json_dict(path: str) -> Dict[str, Any]:
    if not path or not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            obj = json.load(fh)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


import json  # noqa: E402  (used by _load_json_dict)


def prewarm_cache(
    input_paths: List[str],
    cache_file: str = "",
    delay: float = 0.4,
    max_vt: Optional[int] = None,
    dry_run: bool = False,
    quiet: bool = False,
) -> Dict[str, Any]:
    """Resolve uncached benchmark IOCs through multi-tier TI into an isolated benchmark cache file."""
    target_cache = cache_file or os.path.join(BENCHMARK_DIR, "data", "ti_cache_benchmark.json")
    all_records: List[Dict[str, Any]] = []
    for path in input_paths:
        all_records.extend(read_jsonl(path))

    hashes, public_ips = extract_unique_iocs(all_records)
    orig_cache_path = ti_tools.CACHE_FILE_PATH
    orig_cache_dict = ti_tools.TI_CACHE
    orig_ttl = ti_tools.CACHE_TTL_SECONDS
    orig_vt_key = ti_tools.VIRUSTOTAL_API_KEY
    orig_vt_keys = ti_tools.VIRUSTOTAL_API_KEYS

    merged: Dict[str, Any] = {}
    merged.update(_load_json_dict(orig_cache_path))
    merged.update(_load_json_dict(target_cache))

    skipped_cached = 0
    resolved_now = 0
    errors = 0
    vt_calls_used = 0

    for h in hashes:
        if f"hash:{h}" in merged:
            skipped_cached += 1
    for ip in public_ips:
        if f"ip:{ip}" in merged:
            skipped_cached += 1

    if not dry_run:
        os.makedirs(os.path.dirname(os.path.abspath(target_cache)), exist_ok=True)
        ti_tools.CACHE_FILE_PATH = target_cache
        ti_tools.CACHE_TTL_SECONDS = 86400 * 365
        ti_tools.TI_CACHE = merged
        if hasattr(ti_tools, "reset_ti_budgets"):
            ti_tools.reset_ti_budgets()

        try:
            for h in hashes:
                if f"hash:{h}" in ti_tools.TI_CACHE:
                    continue
                if max_vt is not None and vt_calls_used >= max_vt:
                    ti_tools.VIRUSTOTAL_API_KEY = ""
                    ti_tools.VIRUSTOTAL_API_KEYS = ""
                res = ti_tools.tool_check_file_hash(h)
                if "VT:" in str(res):
                    vt_calls_used += 1
                if "TI_ERROR" in str(res):
                    errors += 1
                else:
                    resolved_now += 1
                if delay > 0:
                    time.sleep(delay)

            for ip in public_ips:
                if f"ip:{ip}" in ti_tools.TI_CACHE:
                    continue
                if max_vt is not None and vt_calls_used >= max_vt:
                    ti_tools.VIRUSTOTAL_API_KEY = ""
                    ti_tools.VIRUSTOTAL_API_KEYS = ""
                res = ti_tools.tool_check_ip_reputation(ip)
                if "VT Malicious:" in str(res):
                    vt_calls_used += 1
                if "TI_ERROR" in str(res):
                    errors += 1
                else:
                    resolved_now += 1
                if delay > 0:
                    time.sleep(delay)
            if ti_tools.TI_CACHE:
                ti_tools.save_ti_cache()
        finally:
            ti_tools.CACHE_FILE_PATH = orig_cache_path
            ti_tools.TI_CACHE = orig_cache_dict
            ti_tools.CACHE_TTL_SECONDS = orig_ttl
            ti_tools.VIRUSTOTAL_API_KEY = orig_vt_key
            ti_tools.VIRUSTOTAL_API_KEYS = orig_vt_keys
            if hasattr(ti_tools, "reset_ti_budgets"):
                ti_tools.reset_ti_budgets()

    summary = {
        "records": len(all_records),
        "unique_hashes": len(hashes),
        "unique_ips": len(public_ips),
        "skipped_cached": skipped_cached,
        "resolved_now": resolved_now,
        "errors": errors,
        "cache_file": target_cache,
        "dry_run": dry_run,
    }
    if not quiet:
        print(
            f"[PREWARM] records={summary['records']} hashes={summary['unique_hashes']} "
            f"public_ips={summary['unique_ips']} cached={summary['skipped_cached']} "
            f"resolved_now={summary['resolved_now']} errors={summary['errors']} "
            f"dry_run={dry_run} -> {target_cache}"
        )
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Pre-warm benchmark TI cache via multi-tier waterfall.")
    parser.add_argument("--input", nargs="+", required=True, help="One or more benchmark JSONL files.")
    parser.add_argument(
        "--cache-file",
        default=os.path.join(BENCHMARK_DIR, "data", "ti_cache_benchmark.json"),
        help="Target isolated TI cache JSON file.",
    )
    parser.add_argument("--delay", type=float, default=0.4, help="Delay in seconds between external lookups.")
    parser.add_argument("--max-vt", type=int, default=None, help="Optional cap on VirusTotal lookups during prewarm.")
    parser.add_argument("--dry-run", action="store_true", help="Inspect IOC counts only without making HTTP calls.")
    parser.add_argument("--quiet", action="store_true", help="Suppress summary output.")
    args = parser.parse_args()

    prewarm_cache(
        input_paths=args.input,
        cache_file=args.cache_file,
        delay=args.delay,
        max_vt=args.max_vt,
        dry_run=args.dry_run,
        quiet=args.quiet,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
