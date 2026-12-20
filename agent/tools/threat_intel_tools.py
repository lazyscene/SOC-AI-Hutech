import os
import json
import time
import re
import ipaddress
import requests
from collections import deque
from tools.base import register_tool
from web.state import STATE, log_event
from core.models import normalize_hash, is_empty_file_hash
from core.network_utils import classify_subnet, is_valid_ip, is_private_ip, is_external_wan_ip
from core.misp_vault import query_ioc_vault, fetch_open_misp_feeds
from core.threat_intel_resolver import ProviderBudgetGuard, ThreatIntelResolver


def _env_flag(name: str, default: bool = True) -> bool:
    raw = os.getenv(name)
    if raw is None or str(raw).strip() == "":
        return default
    return str(raw).strip().lower() not in ("0", "false", "no", "off")


# 1. API Keys & Cấu hình (Lấy từ biến môi trường, không để hardcode key thật)
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
VIRUSTOTAL_API_KEYS = os.getenv("VIRUSTOTAL_API_KEYS", "")
HYBRID_ANALYSIS_API_KEY = os.getenv("HYBRID_ANALYSIS_API_KEY", "")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
ABUSECH_AUTH_KEY = os.getenv("ABUSECH_AUTH_KEY", "")
OTX_API_KEY = os.getenv("OTX_API_KEY", "")
GREYNOISE_API_KEY = os.getenv("GREYNOISE_API_KEY", "")
CIRCL_HASHLOOKUP_ENABLED = _env_flag("CIRCL_HASHLOOKUP_ENABLED", True)
SHODAN_INTERNETDB_ENABLED = _env_flag("SHODAN_INTERNETDB_ENABLED", True)

MISP_FILE_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "misp_iocs.json")
MITRE_FILE_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "mitre_attack_kb.json")
CACHE_FILE_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "ti_cache.json")

DEFAULT_CACHE_TTL_SECONDS = 3600
CACHE_TTL_SECONDS = DEFAULT_CACHE_TTL_SECONDS  # Lưu cache mặc định 1 giờ cho bản ghi cũ

# 2. Bộ nhớ đệm TI_CACHE (In-memory + File)
TI_CACHE = {}
_vt_call_history = deque(maxlen=10)
_BUDGET_GUARD = ProviderBudgetGuard()


def load_ti_cache():
    global TI_CACHE
    if os.path.exists(CACHE_FILE_PATH):
        try:
            with open(CACHE_FILE_PATH, "r", encoding="utf-8") as f:
                TI_CACHE = json.load(f)
        except Exception:
            TI_CACHE = {}


def save_ti_cache():
    try:
        with open(CACHE_FILE_PATH, "w", encoding="utf-8") as f:
            json.dump(TI_CACHE, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


load_ti_cache()


def get_cached(key: str):
    item = TI_CACHE.get(key)
    if item:
        ttl = CACHE_TTL_SECONDS if CACHE_TTL_SECONDS != DEFAULT_CACHE_TTL_SECONDS else (item.get("ttl") or CACHE_TTL_SECONDS)
        if time.time() - item.get("time", 0) < ttl:
            return item.get("result")
    return None


def set_cached(key: str, result: str, ttl_seconds: int = None):
    entry = {
        "time": time.time(),
        "result": result,
    }
    if ttl_seconds is not None:
        entry["ttl"] = int(ttl_seconds)
    TI_CACHE[key] = entry
    save_ti_cache()


def rate_limit_vt():
    """Bảo vệ Rate Limit VirusTotal Free Tier: tối đa 4 requests / phút cho mỗi slot gọi."""
    now = time.time()
    while _vt_call_history and (now - _vt_call_history[0] > 60):
        _vt_call_history.popleft()

    pool = _get_vt_keys()
    max_per_min = 4 * max(1, len(pool))
    if len(_vt_call_history) >= max_per_min:
        wait_seconds = 60 - (now - _vt_call_history[0]) + 0.5
        if 0 < wait_seconds <= 5:
            time.sleep(wait_seconds)
        elif wait_seconds > 5:
            return False
    _vt_call_history.append(time.time())
    return True


def _get_vt_keys():
    keys = []
    for raw in str(VIRUSTOTAL_API_KEYS or "").split(","):
        clean = raw.strip()
        if clean and clean not in keys:
            keys.append(clean)
    single = str(VIRUSTOTAL_API_KEY or "").strip()
    if single and single not in keys:
        keys.append(single)
    return keys


def _build_runtime_config():
    return {
        "circl_enabled": bool(CIRCL_HASHLOOKUP_ENABLED),
        "shodan_enabled": bool(SHODAN_INTERNETDB_ENABLED),
        "hybrid_analysis_api_key": str(HYBRID_ANALYSIS_API_KEY or "").strip(),
        "abusech_auth_key": str(ABUSECH_AUTH_KEY or "").strip(),
        "otx_api_key": str(OTX_API_KEY or "").strip(),
        "greynoise_api_key": str(GREYNOISE_API_KEY or "").strip(),
        "abuseipdb_api_key": str(ABUSEIPDB_API_KEY or "").strip(),
        "virustotal_keys": _get_vt_keys(),
    }


def reset_ti_budgets():
    _BUDGET_GUARD.reset()
    _vt_call_history.clear()


def get_ti_provider_health():
    return _BUDGET_GUARD.get_health()


# 3. Helper kiểm tra MISP nội bộ (Truy vấn trực tiếp kho SQLite misp_vault.db)
def query_misp_internal(indicator: str):
    return query_ioc_vault(indicator)


_RESOLVER = ThreatIntelResolver(
    budget_guard=_BUDGET_GUARD,
    misp_lookup=lambda ind: query_misp_internal(ind),
    cache_get=lambda key: get_cached(key),
    cache_set=lambda key, val, ttl: set_cached(key, val, ttl_seconds=ttl),
    http_get=lambda *a, **kw: requests.get(*a, **kw),
    http_post=lambda *a, **kw: requests.post(*a, **kw),
    config_getter=_build_runtime_config,
    vt_rate_hook=lambda: rate_limit_vt(),
)


# ==========================================
# TOOL 1: CHECK IP REPUTATION
# ==========================================
IP_REPUTATION_SCHEMA = {
    "name": "tool_check_ip_reputation",
    "description": "Tra cuu danh tieng IP đa tang (MISP, GreyNoise, AbuseIPDB, OTX, Shodan InternetDB, VirusTotal) hoac phan loai subnet noi bo.",
    "parameters": {
        "type": "object",
        "properties": {
            "ip": {"type": "string", "description": "Dia chi IP can kiem tra (vi du: 192.168.63.250 hoac 8.8.8.8)"}
        },
        "required": ["ip"]
    }
}


def _append_pfsense_memory_tag(clean_ip: str, result_str: str) -> str:
    """Gắn nhãn trạng thái đã chặn trên pfSense nếu IP đang nằm trong SOC_BLOCKLIST."""
    blocked_ips = STATE.get("stats", {}).get("blocked_ips", [])
    if clean_ip in blocked_ips and "[pfSense:" not in result_str:
        return f"{result_str} [pfSense: ĐÃ CHẶN trong SOC_BLOCKLIST]"
    return result_str


@register_tool(IP_REPUTATION_SCHEMA)
def tool_check_ip_reputation(ip: str):
    clean_ip = (ip or "").strip()
    log_event("TOOL", f"Tra cứu Threat Intel danh tiếng IP: {clean_ip}")
    result = _RESOLVER.resolve_ip(clean_ip)
    return _append_pfsense_memory_tag(clean_ip, result)


# ==========================================
# TOOL 2: CHECK FILE HASH
# ==========================================
FILE_HASH_SCHEMA = {
    "name": "tool_check_file_hash",
    "description": "Kiem tra ma hash file (MD5, SHA1, SHA256) qua chuoi da tang: MISP Vault -> CIRCL Hashlookup -> Hybrid Analysis -> VirusTotal.",
    "parameters": {
        "type": "object",
        "properties": {
            "file_hash": {"type": "string", "description": "Chuoi ma hash MD5/SHA1/SHA256 (vi du: 44d88612fea8a8f36de82e1278abb02f)"}
        },
        "required": ["file_hash"]
    }
}


@register_tool(FILE_HASH_SCHEMA)
def tool_check_file_hash(file_hash: str):
    valid_hash = normalize_hash(file_hash)
    if not valid_hash:
        return f"[Bỏ qua] Mã hash không hợp lệ: '{file_hash}'. Yêu cầu chuỗi Hexadecimal MD5 (32), SHA1 (40), hoặc SHA256 (64 ký tự)."

    if is_empty_file_hash(valid_hash):
        return "[TI Hash] Tep rong 0 byte (empty file hash chuan he thong) — bo qua tra cuu VirusTotal/MISP. Verdict: UNKNOWN"

    log_event("TOOL", f"Tra cứu Threat Intel mã Hash: {valid_hash[:16]}...")
    return _RESOLVER.resolve_hash(valid_hash)

# ==========================================
# TOOL 3: QUERY MISP IOC
# ==========================================
MISP_QUERY_SCHEMA = {
    "name": "tool_query_misp_ioc",
    "description": "Tra cuu chi so xam pham IOC (IP, Hash, Domain, URL, CVE) trong kho du lieu MISP noi bo.",
    "parameters": {
        "type": "object",
        "properties": {
            "indicator": {"type": "string", "description": "Chi so IOC can tra cuu (IP, hash, domain, url, CVE)"}
        },
        "required": ["indicator"]
    }
}

@register_tool(MISP_QUERY_SCHEMA)
def tool_query_misp_ioc(indicator: str):
    clean_ind = (indicator or "").strip()
    log_event("TOOL", f"Tra cứu kho IOC MISP Vault: {clean_ind}")
    match = query_misp_internal(clean_ind)
    if match:
        return (f"[MISP IOC] Khớp {match.get('id')}: [{match.get('type')}] {match.get('value')} | "
                f"Threat: {match.get('threat_level')} | Nguồn: {match.get('source', 'MISP')} | "
                f"Mô tả: {match.get('comment')}")[:300]
    return f"[MISP IOC] Không tìm thấy chỉ số '{clean_ind}' trong kho MISP Vault."

# ==========================================
# TOOL 4: LOOKUP MITRE ATT&CK
# ==========================================
MITRE_LOOKUP_SCHEMA = {
    "name": "tool_lookup_mitre_attack",
    "description": "Tra cuu ky thuat MITRE ATT&CK (nhu T1046, T1110, T1059.001, T1190, T1505.003, T1021) de lay Tactic, Mo ta va Cach khac phuc.",
    "parameters": {
        "type": "object",
        "properties": {
            "technique_id_or_keyword": {"type": "string", "description": "Ma ky thuat (vi du T1046, T1110) hoac tu khoa (scan, brute force, powershell, rce, webshell)"}
        },
        "required": ["technique_id_or_keyword"]
    }
}

@register_tool(MITRE_LOOKUP_SCHEMA)
def tool_lookup_mitre_attack(technique_id_or_keyword: str):
    query = (technique_id_or_keyword or "").strip()
    log_event("TOOL", f"Tra cứu MITRE ATT&CK KB: {query}")
    if not os.path.exists(MITRE_FILE_PATH):
        return f"[MITRE ATT&CK] Chưa tìm thấy tệp cơ sở tri thức {MITRE_FILE_PATH}."

    try:
        with open(MITRE_FILE_PATH, "r", encoding="utf-8") as f:
            kb = json.load(f)

        norm_key = query.upper()
        if norm_key in kb:
            t = kb[norm_key]
            return (f"[MITRE ATT&CK] [{t.get('id')} - {t.get('name')}] | "
                    f"Tactic: {t.get('tactic')} | Mô tả: {t.get('description')} | "
                    f"Khắc phục: {t.get('mitigation')}")[:400]

        q_lower = query.lower()
        for tid, t in kb.items():
            if (q_lower in tid.lower() or 
                q_lower in t.get("name", "").lower() or 
                q_lower in t.get("tactic", "").lower() or
                q_lower in t.get("description", "").lower()):
                return (f"[MITRE ATT&CK] [{t.get('id')} - {t.get('name')}] | "
                        f"Tactic: {t.get('tactic')} | Mô tả: {t.get('description')} | "
                        f"Khắc phục: {t.get('mitigation')}")[:400]

        if not re.fullmatch(r"t\d{4}(?:\.\d{3})?", q_lower):
            tokens = list(dict.fromkeys(tok for tok in re.findall(r"[a-z0-9]+", q_lower) if len(tok) >= 2))
            if len(tokens) >= 2:
                best_entry = None
                best_score = 0
                for tid, t in kb.items():
                    blob = " ".join([
                        str(tid),
                        str(t.get("name", "")),
                        str(t.get("tactic", "")),
                        str(t.get("description", "")),
                    ]).lower()
                    score = sum(1 for tok in tokens if tok in blob)
                    if score > best_score:
                        best_score = score
                        best_entry = t
                if best_entry and (best_score == len(tokens) or (best_score >= 2 and best_score / len(tokens) >= 0.6)):
                    return (
                        f"[MITRE ATT&CK] [{best_entry.get('id')} - {best_entry.get('name')}] | "
                        f"Tactic: {best_entry.get('tactic')} | Mô tả: {best_entry.get('description')} | "
                        f"Khắc phục: {best_entry.get('mitigation')}"
                    )[:400]

    except Exception as e:
        log_event("ERROR", f"Lỗi tra cứu MITRE ATT&CK: {e}")

    return f"[MITRE ATT&CK] Không tìm thấy kỹ thuật phù hợp với từ khóa '{query}'."
