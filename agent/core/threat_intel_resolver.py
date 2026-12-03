"""Deep-module multi-tier Threat Intelligence resolver with budget & circuit-breaker protection."""

from collections import deque
from dataclasses import dataclass, field
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional
import requests

from core.network_utils import classify_subnet, is_external_wan_ip, is_private_ip, is_valid_ip
from web.state import log_event

HASH_KNOWN_TTL_SECONDS = 7 * 86400
HASH_UNKNOWN_TTL_SECONDS = 86400
IP_CACHE_TTL_SECONDS = 6 * 3600

DEFAULT_PROVIDER_LIMITS: Dict[str, Dict[str, int]] = {
    "circl": {"max_per_min": 30, "max_per_day": 5000},
    "hybrid_analysis": {"max_per_min": 180, "max_per_day": 10000},
    "malwarebazaar": {"max_per_min": 10, "max_per_day": 150},
    "otx": {"max_per_min": 30, "max_per_day": 3000},
    "virustotal": {"max_per_min": 4, "max_per_day": 480},
    "greynoise": {"max_per_min": 25, "max_per_day": 1000},
    "abuseipdb": {"max_per_min": 25, "max_per_day": 950},
    "shodan_internetdb": {"max_per_min": 30, "max_per_day": 5000},
}


@dataclass
class _SlotBudgetState:
    minute_calls: deque = field(default_factory=deque)
    day_bucket: int = -1
    day_count: int = 0
    blocked_until: float = 0.0
    last_reason: str = ""


class ProviderBudgetGuard:
    """Enforces per-minute, per-day, multi-key rotation, and cooldown circuit-breakers."""

    def __init__(
        self,
        clock: Callable[[], float] = time.time,
        limits: Optional[Dict[str, Dict[str, int]]] = None,
    ):
        self._clock = clock
        self._limits = {k: dict(v) for k, v in (limits or DEFAULT_PROVIDER_LIMITS).items()}
        self._lock = threading.Lock()
        self._slots: Dict[str, _SlotBudgetState] = {}

    def _slot_key(self, provider: str, key: str = "") -> str:
        clean = (key or "").strip()
        return f"{provider}:{clean}" if clean else f"{provider}:default"

    def _refresh_windows(self, st: _SlotBudgetState, now: float) -> None:
        while st.minute_calls and (now - st.minute_calls[0] >= 60.0):
            st.minute_calls.popleft()
        cur_day = int(now // 86400)
        if st.day_bucket != cur_day:
            st.day_bucket = cur_day
            st.day_count = 0

    def acquire(self, provider: str, api_keys: Optional[Iterable[str]] = None) -> Optional[str]:
        """Try acquiring a budget slot; returns chosen key (or 'default' for keyless providers) or None."""
        cfg = self._limits.get(provider, {"max_per_min": 20, "max_per_day": 1000})
        max_min = int(cfg.get("max_per_min", 20))
        max_day = int(cfg.get("max_per_day", 1000))

        candidates: List[str]
        if api_keys is not None:
            candidates = [k.strip() for k in api_keys if str(k).strip()]
            if not candidates:
                return None
        else:
            candidates = [""]

        now = float(self._clock())
        with self._lock:
            for key in candidates:
                sk = self._slot_key(provider, key)
                st = self._slots.setdefault(sk, _SlotBudgetState())
                self._refresh_windows(st, now)
                if st.blocked_until > now:
                    continue
                if len(st.minute_calls) >= max_min:
                    continue
                if st.day_count >= max_day:
                    continue
                st.minute_calls.append(now)
                st.day_count += 1
                return key if key else "default"
        return None

    def trip_cooldown(
        self,
        provider: str,
        status_code: int = 429,
        key: str = "",
        detail: str = "",
        cooldown_seconds: Optional[float] = None,
    ) -> float:
        """Open a cooldown circuit-breaker window when rate-limited (429) or temporarily banned (403)."""
        now = float(self._clock())
        detail_low = (detail or "").lower()
        if cooldown_seconds is not None:
            duration = float(cooldown_seconds)
        elif status_code in (401, 403) or "72 hour" in detail_low or "banned" in detail_low or "blocked" in detail_low:
            duration = 10800.0  # 3 hours protective pause to prevent escalation to 72h ban
        else:
            duration = 1800.0 if provider == "malwarebazaar" else 900.0

        sk = self._slot_key(provider, key)
        with self._lock:
            st = self._slots.setdefault(sk, _SlotBudgetState())
            st.blocked_until = max(st.blocked_until, now + duration)
            st.last_reason = f"HTTP {status_code}: {detail[:80]}".strip(": ")
        return duration

    def reset(self) -> None:
        with self._lock:
            self._slots.clear()

    def get_health(self) -> Dict[str, Any]:
        """Return safe telemetry without exposing raw API key values."""
        now = float(self._clock())
        report: Dict[str, Any] = {}
        with self._lock:
            for sk, st in self._slots.items():
                self._refresh_windows(st, now)
                prov, key_part = sk.split(":", 1)
                masked = "default" if key_part == "default" else f"***{key_part[-4:]}"
                report.setdefault(prov, []).append(
                    {
                        "slot": masked,
                        "calls_last_min": len(st.minute_calls),
                        "calls_today": st.day_count,
                        "cooldown_remaining_sec": max(0, int(round(st.blocked_until - now))),
                        "last_reason": st.last_reason,
                    }
                )
        return report


@dataclass
class TierFinding:
    provider: str
    verdict: str  # MALICIOUS, SUSPICIOUS, CLEAN, NOT_FOUND, ERROR, SKIPPED
    summary: str = ""
    authoritative: bool = False
    clean_answer: bool = False
    rate_limited: bool = False
    ttl_seconds: int = HASH_UNKNOWN_TTL_SECONDS
    score: int = 0


def _detect_hash_algo(clean_hash: str) -> str:
    n = len(clean_hash)
    if n == 32:
        return "md5"
    if n == 40:
        return "sha1"
    return "sha256"


def _is_eicar_text(*parts: Any) -> bool:
    combined = " ".join(str(p or "") for p in parts).lower()
    return "eicar" in combined


class ThreatIntelResolver:
    """Deep module orchestrating multi-tier hash and IP threat intelligence lookups."""

    def __init__(
        self,
        budget_guard: ProviderBudgetGuard,
        misp_lookup: Callable[[str], Optional[Dict[str, Any]]],
        cache_get: Callable[[str], Optional[str]],
        cache_set: Callable[[str, str, int], None],
        http_get: Callable[..., Any] = requests.get,
        http_post: Callable[..., Any] = requests.post,
        config_getter: Optional[Callable[[], Dict[str, Any]]] = None,
        vt_rate_hook: Optional[Callable[[], bool]] = None,
    ):
        self._budget = budget_guard
        self._misp_lookup = misp_lookup
        self._cache_get = cache_get
        self._cache_set = cache_set
        self._http_get = http_get
        self._http_post = http_post
        self._config_getter = config_getter or (lambda: {})
        self._vt_rate_hook = vt_rate_hook

    def get_provider_health(self) -> Dict[str, Any]:
        return self._budget.get_health()

    def _cfg(self) -> Dict[str, Any]:
        return self._config_getter() or {}

    def _lookup_circl_hash(self, clean_hash: str, cfg: Dict[str, Any]) -> TierFinding:
        if not cfg.get("circl_enabled", True):
            return TierFinding("circl", "SKIPPED")
        if not self._budget.acquire("circl"):
            return TierFinding("circl", "ERROR", rate_limited=True)

        algo = _detect_hash_algo(clean_hash)
        url = f"https://hashlookup.circl.lu/lookup/{algo}/{clean_hash}"
        try:
            resp = self._http_get(url, headers={"accept": "application/json"}, timeout=6)
            code = getattr(resp, "status_code", 0)
            if code == 200:
                data = resp.json() if isinstance(resp.json(), dict) else {}
                known_mal = data.get("KnownMalicious")
                if known_mal:
                    src_tag = known_mal[0] if isinstance(known_mal, list) else str(known_mal)
                    return TierFinding(
                        "circl",
                        "MALICIOUS",
                        summary=f"[TI Hash] CIRCL KnownMalicious ({src_tag}). Verdict: MALICIOUS",
                        authoritative=True,
                        clean_answer=True,
                        ttl_seconds=HASH_KNOWN_TTL_SECONDS,
                    )
                try:
                    trust = int(data.get("hashlookup:trust", 50))
                except (TypeError, ValueError):
                    trust = 50
                fname = str(data.get("FileName") or data.get("FilePath") or "").strip()
                prod = data.get("ProductCode")
                prod_name = str(prod.get("ProductName", "") if isinstance(prod, dict) else "").strip()
                has_provenance = any(
                    bool(data.get(k))
                    for k in ("FileName", "FilePath", "ProductCode", "OpSystemCode", "PackageName", "source", "SHA-256", "MD5", "SHA-1")
                )
                detail = prod_name or fname or "Verified Known File"
                if trust >= 50 and has_provenance:
                    return TierFinding(
                        "circl",
                        "CLEAN",
                        summary=f"[TI Hash] CIRCL Known-Good ({detail[:70]}, trust={trust}). Verdict: CLEAN",
                        authoritative=True,
                        clean_answer=True,
                        ttl_seconds=HASH_KNOWN_TTL_SECONDS,
                    )
                return TierFinding(
                    "circl",
                    "NOT_FOUND",
                    summary=f"CIRCL low trust ({trust})",
                    clean_answer=False,
                )
            if code == 404:
                return TierFinding("circl", "NOT_FOUND", clean_answer=True)
            if code in (429, 403):
                self._budget.trip_cooldown("circl", status_code=code, detail=getattr(resp, "text", ""))
                return TierFinding("circl", "ERROR", rate_limited=True)
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            log_event("ERROR", f"Lỗi gọi CIRCL Hashlookup: {exc}")
        return TierFinding("circl", "ERROR")

    @staticmethod
    def _pick_hybrid_analysis_entry(payload: Any) -> Optional[Dict[str, Any]]:
        if isinstance(payload, dict):
            reports = payload.get("reports")
            if isinstance(reports, list) and reports and isinstance(reports[0], dict):
                # Prefer top-level verdict/threat_score if present on /overview/{sha256}, else pick highest-risk dict report
                if any(k in payload for k in ("verdict", "threat_score", "av_detect", "vx_family")):
                    return payload
                candidates = [r for r in reports if isinstance(r, dict)]
            else:
                return payload
        elif isinstance(payload, list):
            candidates = [r for r in payload if isinstance(r, dict)]
        else:
            return None

        if not candidates:
            return None

        rank = {"malicious": 3, "suspicious": 2, "no specific threat": 1, "no specific threat found": 1, "benign": 1, "whitelisted": 1}
        return max(
            candidates,
            key=lambda r: (
                rank.get(str(r.get("verdict") or "").strip().lower(), 0),
                int(r.get("threat_score") or 0),
                int(r.get("av_detect") or 0),
            ),
        )

    @staticmethod
    def _header_ci(resp: Any, name: str) -> str:
        hdrs = getattr(resp, "headers", None)
        if not isinstance(hdrs, dict) and not hasattr(hdrs, "items"):
            return ""
        target = name.lower()
        for k, v in hdrs.items():
            if str(k).lower() == target:
                return str(v or "").strip()
        return ""

    def _lookup_hybrid_analysis_hash(self, clean_hash: str, cfg: Dict[str, Any]) -> TierFinding:
        key = str(cfg.get("hybrid_analysis_api_key") or "").strip()
        if not key:
            return TierFinding("hybrid_analysis", "SKIPPED")
        slot = self._budget.acquire("hybrid_analysis", api_keys=[key])
        if not slot:
            return TierFinding("hybrid_analysis", "ERROR", rate_limited=True)

        headers = {
            "api-key": slot,
            "User-Agent": "Falcon Sandbox",
            "Accept": "application/json",
        }
        try:
            if len(clean_hash) == 64:
                resp = self._http_get(
                    f"https://www.hybrid-analysis.com/api/v2/overview/{clean_hash}",
                    headers=headers,
                    timeout=8,
                )
            else:
                resp = self._http_post(
                    "https://www.hybrid-analysis.com/api/v2/search/hash",
                    headers=headers,
                    data={"hash": clean_hash},
                    timeout=8,
                )

            if self._header_ci(resp, "x-ratelimit-remaining") == "0":
                self._budget.trip_cooldown(
                    "hybrid_analysis",
                    status_code=200,
                    key=slot,
                    detail="X-RateLimit-Remaining=0",
                    cooldown_seconds=60.0,
                )

            code = getattr(resp, "status_code", 0)
            if code in (429, 403, 401):
                self._budget.trip_cooldown("hybrid_analysis", status_code=code, key=slot, detail=getattr(resp, "text", ""))
                log_event("WARNING", f"Hybrid Analysis HTTP {code} -> kích hoạt cooldown bảo vệ quota")
                return TierFinding("hybrid_analysis", "ERROR", rate_limited=True)
            if code == 404:
                return TierFinding("hybrid_analysis", "NOT_FOUND", clean_answer=True)
            if code == 200:
                entry = self._pick_hybrid_analysis_entry(resp.json())
                if not entry:
                    return TierFinding("hybrid_analysis", "NOT_FOUND", clean_answer=True)

                ha_verdict = str(entry.get("verdict") or "").strip().lower()
                try:
                    score = int(entry.get("threat_score") or 0)
                except (TypeError, ValueError):
                    score = 0
                try:
                    av_detect = int(entry.get("av_detect") or 0)
                except (TypeError, ValueError):
                    av_detect = 0
                family = str(entry.get("vx_family") or "").strip()
                is_eicar = _is_eicar_text(family, entry.get("last_file_name"), entry.get("tags"))

                label = family or (ha_verdict or "Analyzed")
                if is_eicar or ha_verdict == "malicious" or score >= 70 or av_detect >= 25:
                    return TierFinding(
                        "hybrid_analysis",
                        "MALICIOUS",
                        summary=f"[TI Hash] HybridAnalysis: {label[:45]} (score={score}, av={av_detect}%). Verdict: MALICIOUS",
                        authoritative=True,
                        clean_answer=True,
                        ttl_seconds=HASH_KNOWN_TTL_SECONDS,
                    )
                if ha_verdict == "whitelisted" or (
                    ha_verdict in ("no specific threat", "no specific threat found", "benign")
                    and score == 0
                    and av_detect == 0
                ):
                    return TierFinding(
                        "hybrid_analysis",
                        "CLEAN",
                        summary=f"[TI Hash] HybridAnalysis: No Specific Threat (score={score}, av={av_detect}%). Verdict: CLEAN",
                        authoritative=True,
                        clean_answer=True,
                        ttl_seconds=HASH_KNOWN_TTL_SECONDS,
                    )
                if ha_verdict == "suspicious" or score >= 25 or av_detect > 0:
                    return TierFinding(
                        "hybrid_analysis",
                        "SUSPICIOUS",
                        summary=f"[TI Hash] HybridAnalysis: {label[:45]} (score={score}, av={av_detect}%). Verdict: SUSPICIOUS",
                        authoritative=False,
                        clean_answer=True,
                        ttl_seconds=HASH_UNKNOWN_TTL_SECONDS,
                    )
                return TierFinding("hybrid_analysis", "NOT_FOUND", clean_answer=True)
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            log_event("ERROR", f"Lỗi gọi Hybrid Analysis API: {exc}")
        return TierFinding("hybrid_analysis", "ERROR")

    def _lookup_vt_hash(self, clean_hash: str, cfg: Dict[str, Any]) -> TierFinding:
        keys = [str(k).strip() for k in (cfg.get("virustotal_keys") or []) if str(k).strip()]
        if not keys:
            return TierFinding("virustotal", "SKIPPED")
        if self._vt_rate_hook is not None and not self._vt_rate_hook():
            return TierFinding("virustotal", "ERROR", rate_limited=True)
        slot = self._budget.acquire("virustotal", api_keys=keys)
        if not slot:
            return TierFinding("virustotal", "ERROR", rate_limited=True)

        url = f"https://www.virustotal.com/api/v3/files/{clean_hash}"
        try:
            resp = self._http_get(url, headers={"x-apikey": slot, "accept": "application/json"}, timeout=10)
            code = getattr(resp, "status_code", 0)
            if code == 200:
                attrs = (resp.json() or {}).get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {}) or {}
                malicious = int(stats.get("malicious", 0) or 0)
                suspicious = int(stats.get("suspicious", 0) or 0)
                total = sum(int(v or 0) for v in stats.values())
                label = str(
                    (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label") or "Unknown"
                )
                is_eicar = _is_eicar_text(label)
                if is_eicar or malicious >= 3:
                    verdict = "MALICIOUS"
                    ttl = HASH_KNOWN_TTL_SECONDS
                elif malicious > 0 or suspicious > 0:
                    verdict = "SUSPICIOUS"
                    ttl = HASH_UNKNOWN_TTL_SECONDS
                else:
                    verdict = "CLEAN"
                    ttl = HASH_KNOWN_TTL_SECONDS
                extra = " (EICAR Test Signature)" if is_eicar else ""
                return TierFinding(
                    "virustotal",
                    verdict,
                    summary=(
                        f"[TI Hash] VT: {malicious}/{total} engines, Suspicious: {suspicious}, "
                        f"Threat: {label}{extra}. Verdict: {verdict}"
                    ),
                    authoritative=True,
                    clean_answer=True,
                    ttl_seconds=ttl,
                )
            if code == 404:
                return TierFinding("virustotal", "NOT_FOUND", clean_answer=True)
            if code in (429, 403):
                self._budget.trip_cooldown("virustotal", status_code=code, key=slot, detail=getattr(resp, "text", ""))
                log_event("WARNING", "VirusTotal Hash Rate Limit (HTTP 429)")
                return TierFinding("virustotal", "ERROR", rate_limited=True)
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            log_event("ERROR", f"Lỗi gọi VirusTotal File: {exc}")
        return TierFinding("virustotal", "ERROR")

    def resolve_hash(self, clean_hash: str) -> str:
        """Resolve normalized MD5/SHA1/SHA256 through Tier 0 -> Tier 1 (CIRCL) -> Tier 2 (Hybrid Analysis) -> Tier 3 (VT)."""
        cache_key = f"hash:{clean_hash}"
        cached = self._cache_get(cache_key)
        if cached:
            return cached

        # Tier 0: Local MISP Vault (short-circuit immediately on known IOC)
        misp_match = self._misp_lookup(clean_hash)
        if misp_match:
            comment = str(misp_match.get("comment", ""))
            tag = " (EICAR Test Signature)" if _is_eicar_text(comment) else ""
            res = (
                f"[TI Hash] MISP Khop: {misp_match.get('threat_level')}{tag} - {comment}. "
                f"Verdict: MALICIOUS"
            )[:300]
            self._cache_set(cache_key, res, HASH_KNOWN_TTL_SECONDS)
            return res

        cfg = self._cfg()
        findings: List[TierFinding] = []
        suspicious_hint: Optional[TierFinding] = None

        for lookup_fn in (
            self._lookup_circl_hash,
            self._lookup_hybrid_analysis_hash,
            self._lookup_vt_hash,
        ):
            finding = lookup_fn(clean_hash, cfg)
            findings.append(finding)
            if finding.authoritative and finding.verdict in ("MALICIOUS", "CLEAN", "SUSPICIOUS"):
                out = finding.summary[:300]
                self._cache_set(cache_key, out, finding.ttl_seconds)
                return out
            if finding.verdict == "SUSPICIOUS" and suspicious_hint is None:
                suspicious_hint = finding

        if suspicious_hint is not None:
            out = suspicious_hint.summary[:300]
            self._cache_set(cache_key, out, suspicious_hint.ttl_seconds)
            return out

        any_rate_or_err = any(f.rate_limited or f.verdict == "ERROR" for f in findings)
        any_clean_answer = any(f.clean_answer for f in findings)

        if any_rate_or_err:
            return "[TI Hash] Khong the hoan tat tra cuu TI (Rate Limit/Loi API) va khong co trong MISP. Status: TI_ERROR / UNKNOWN"

        if any_clean_answer:
            res = "[TI Hash] Hash chua tung xuat hien tren CIRCL/HybridAnalysis/VT va MISP (404 Not Found). Verdict: UNKNOWN"
            self._cache_set(cache_key, res, HASH_UNKNOWN_TTL_SECONDS)
            return res

        return "[TI Hash] Chua ghi nhan trong MISP/TI (offline hoac chua cau hinh API). Verdict: UNKNOWN"

    def _lookup_greynoise_ip(self, clean_ip: str, cfg: Dict[str, Any]) -> TierFinding:
        key = str(cfg.get("greynoise_api_key") or "").strip()
        if not key:
            return TierFinding("greynoise", "SKIPPED")
        slot = self._budget.acquire("greynoise", api_keys=[key])
        if not slot:
            return TierFinding("greynoise", "ERROR", rate_limited=True)

        url = f"https://api.greynoise.io/v3/community/{clean_ip}"
        try:
            resp = self._http_get(
                url,
                headers={"key": slot, "accept": "application/json"},
                timeout=6,
            )
            code = getattr(resp, "status_code", 0)
            if code == 200:
                data = resp.json() if isinstance(resp.json(), dict) else {}
                riot = bool(data.get("riot"))
                classification = str(data.get("classification") or "").lower()
                actor = str(data.get("name") or "").strip()
                actor_part = f" ({actor[:35]})" if actor else ""
                if riot or classification == "benign":
                    return TierFinding(
                        "greynoise",
                        "CLEAN",
                        summary=f"[TI Public IP] {clean_ip}. GreyNoise RIOT/Benign{actor_part}. Verdict: CLEAN",
                        authoritative=True,
                        clean_answer=True,
                        ttl_seconds=IP_CACHE_TTL_SECONDS,
                    )
                if classification == "malicious":
                    return TierFinding(
                        "greynoise",
                        "MALICIOUS",
                        summary=f"[TI Public IP] {clean_ip}. GreyNoise Malicious Scanner{actor_part}. Verdict: MALICIOUS",
                        authoritative=True,
                        clean_answer=True,
                        ttl_seconds=IP_CACHE_TTL_SECONDS,
                    )
                return TierFinding("greynoise", "NOT_FOUND", clean_answer=True)
            if code == 404:
                return TierFinding("greynoise", "NOT_FOUND", clean_answer=True)
            if code in (429, 403):
                self._budget.trip_cooldown("greynoise", status_code=code, key=slot, detail=getattr(resp, "text", ""))
                return TierFinding("greynoise", "ERROR", rate_limited=True)
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            log_event("ERROR", f"Lỗi gọi GreyNoise Community: {exc}")
        return TierFinding("greynoise", "ERROR")

    def _lookup_abuseipdb_ip(self, clean_ip: str, cfg: Dict[str, Any]) -> Dict[str, Any]:
        key = str(cfg.get("abuseipdb_api_key") or "").strip()
        if not key:
            return {"status": "SKIPPED"}
        slot = self._budget.acquire("abuseipdb", api_keys=[key])
        if not slot:
            return {"status": "ERROR", "rate_limited": True}

        url = "https://api.abuseipdb.com/api/v2/check"
        try:
            resp = self._http_get(
                url,
                params={"ipAddress": clean_ip, "maxAgeInDays": 90},
                headers={"Key": slot, "Accept": "application/json"},
                timeout=8,
            )
            code = getattr(resp, "status_code", 0)
            if code == 200:
                data = (resp.json() or {}).get("data", {}) or {}
                return {
                    "status": "OK",
                    "score": int(data.get("abuseConfidenceScore", 0) or 0),
                    "reports": int(data.get("totalReports", 0) or 0),
                    "country": str(data.get("countryCode") or "XX"),
                    "isp": str(data.get("isp") or "Unknown"),
                }
            if code in (429, 403):
                self._budget.trip_cooldown("abuseipdb", status_code=code, key=slot, detail=getattr(resp, "text", ""))
                log_event("WARNING", "AbuseIPDB Rate Limit (HTTP 429)")
                return {"status": "ERROR", "rate_limited": True}
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            log_event("ERROR", f"Lỗi gọi AbuseIPDB: {exc}")
        return {"status": "ERROR"}

    def _lookup_otx_ip(self, clean_ip: str, cfg: Dict[str, Any]) -> Dict[str, Any]:
        key = str(cfg.get("otx_api_key") or "").strip()
        if not key:
            return {"status": "SKIPPED"}
        slot = self._budget.acquire("otx", api_keys=[key])
        if not slot:
            return {"status": "ERROR", "rate_limited": True}

        url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{clean_ip}/general"
        try:
            resp = self._http_get(
                url,
                headers={"X-OTX-API-KEY": slot, "Accept": "application/json"},
                timeout=8,
            )
            code = getattr(resp, "status_code", 0)
            if code == 200:
                data = resp.json() if isinstance(resp.json(), dict) else {}
                pinfo = data.get("pulse_info") or {}
                return {
                    "status": "OK",
                    "pulses": int(pinfo.get("count") or 0),
                    "country": str(data.get("country_code") or ""),
                }
            if code == 404:
                return {"status": "OK", "pulses": 0, "country": ""}
            if code in (429, 403):
                self._budget.trip_cooldown("otx", status_code=code, key=slot, detail=getattr(resp, "text", ""))
                return {"status": "ERROR", "rate_limited": True}
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            log_event("ERROR", f"Lỗi gọi LevelBlue OTX IP: {exc}")
        return {"status": "ERROR"}

    def _lookup_shodan_internetdb_ip(self, clean_ip: str, cfg: Dict[str, Any]) -> Dict[str, Any]:
        if not cfg.get("shodan_enabled", True):
            return {"status": "SKIPPED"}
        if not self._budget.acquire("shodan_internetdb"):
            return {"status": "ERROR", "rate_limited": True}

        url = f"https://internetdb.shodan.io/{clean_ip}"
        try:
            resp = self._http_get(url, headers={"Accept": "application/json"}, timeout=6)
            code = getattr(resp, "status_code", 0)
            if code == 200:
                data = resp.json() if isinstance(resp.json(), dict) else {}
                return {
                    "status": "OK",
                    "ports": [int(p) for p in (data.get("ports") or [])[:5]],
                    "vulns": [str(v) for v in (data.get("vulns") or [])[:3]],
                    "tags": [str(t).lower() for t in (data.get("tags") or [])[:5]],
                }
            if code == 404:
                return {"status": "OK", "ports": [], "vulns": [], "tags": []}
            if code in (429, 403):
                self._budget.trip_cooldown("shodan_internetdb", status_code=code, detail=getattr(resp, "text", ""))
                return {"status": "ERROR", "rate_limited": True}
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            log_event("ERROR", f"Lỗi gọi Shodan InternetDB: {exc}")
        return {"status": "ERROR"}

    def _lookup_vt_ip(self, clean_ip: str, cfg: Dict[str, Any]) -> Dict[str, Any]:
        keys = [str(k).strip() for k in (cfg.get("virustotal_keys") or []) if str(k).strip()]
        if not keys:
            return {"status": "SKIPPED"}
        if self._vt_rate_hook is not None and not self._vt_rate_hook():
            return {"status": "ERROR", "rate_limited": True}
        slot = self._budget.acquire("virustotal", api_keys=keys)
        if not slot:
            return {"status": "ERROR", "rate_limited": True}

        url = f"https://www.virustotal.com/api/v3/ip_addresses/{clean_ip}"
        try:
            resp = self._http_get(url, headers={"x-apikey": slot, "accept": "application/json"}, timeout=8)
            code = getattr(resp, "status_code", 0)
            if code == 200:
                stats = ((resp.json() or {}).get("data") or {}).get("attributes", {}).get("last_analysis_stats", {}) or {}
                return {"status": "OK", "malicious": int(stats.get("malicious", 0) or 0)}
            if code == 404:
                return {"status": "OK", "malicious": 0}
            if code in (429, 403):
                self._budget.trip_cooldown("virustotal", status_code=code, key=slot, detail=getattr(resp, "text", ""))
                log_event("WARNING", "VirusTotal IP Rate Limit (HTTP 429)")
                return {"status": "ERROR", "rate_limited": True}
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            log_event("ERROR", f"Lỗi gọi VirusTotal IP: {exc}")
        return {"status": "ERROR"}

    def resolve_ip(self, ip: str) -> str:
        """Resolve IP reputation across Private Lab/MISP or Public Tier 0 -> 1 -> 2A -> 2B -> 3."""
        clean_ip = (ip or "").strip()
        if not is_valid_ip(clean_ip):
            return f"[Bỏ qua] Giá trị '{clean_ip}' không phải là địa chỉ IP hợp lệ."

        # Private IP handling stays local (never leaks internal topology externally)
        if is_private_ip(clean_ip):
            subnet_desc = classify_subnet(clean_ip)
            misp_match = self._misp_lookup(clean_ip)
            if misp_match:
                return (
                    f"[TI Private IP] {clean_ip} ({subnet_desc}). "
                    f"Khớp MISP IOC nội bộ: {misp_match.get('threat_level')} - {misp_match.get('comment')} "
                    f"| Verdict: MALICIOUS (Attacker)"
                )[:300]
            if is_external_wan_ip(clean_ip):
                return (
                    f"[TI Private IP] {clean_ip} ({subnet_desc}). "
                    f"IP thuộc dải mạng WAN bên ngoài (Untrusted External Host) đang kết nối/tấn công vào hệ thống bảo vệ. "
                    f"| Verdict: SUSPICIOUS / ATTACKER"
                )[:300]
            return f"[TI Private IP] {clean_ip} ({subnet_desc}). Không có trong danh mục MISP IOC nội bộ. Verdict: CLEAN (Nội bộ)"[:300]

        cache_key = f"ip:{clean_ip}"
        cached = self._cache_get(cache_key)
        if cached:
            return cached

        # Tier 0: Local MISP Vault for Public IP
        misp_match = self._misp_lookup(clean_ip)
        if misp_match:
            res = (
                f"[TI Public IP] {clean_ip}. Khop MISP: {misp_match.get('threat_level')} - "
                f"{misp_match.get('comment')}. Verdict: MALICIOUS"
            )[:300]
            self._cache_set(cache_key, res, IP_CACHE_TTL_SECONDS)
            return res

        cfg = self._cfg()

        # Tier 1: GreyNoise Community noise filter
        gn = self._lookup_greynoise_ip(clean_ip, cfg)
        if gn.authoritative and gn.verdict in ("CLEAN", "MALICIOUS"):
            out = gn.summary[:300]
            self._cache_set(cache_key, out, gn.ttl_seconds)
            return out

        # Tier 2A: AbuseIPDB
        ab = self._lookup_abuseipdb_ip(clean_ip, cfg)
        abuse_ok = ab.get("status") == "OK"
        abuse_score = int(ab.get("score", 0) or 0)
        total_reports = int(ab.get("reports", 0) or 0)
        country = str(ab.get("country") or "Unknown")
        isp = str(ab.get("isp") or "Unknown")

        if abuse_ok and abuse_score >= 50:
            res = (
                f"[TI Public IP] {clean_ip} ({country}, {isp[:25]}). "
                f"AbuseScore: {abuse_score}%, Reports: {total_reports}. Verdict: MALICIOUS"
            )[:300]
            self._cache_set(cache_key, res, IP_CACHE_TTL_SECONDS)
            return res

        # Tier 2B: LevelBlue OTX + Shodan InternetDB
        otx = self._lookup_otx_ip(clean_ip, cfg)
        otx_ok = otx.get("status") == "OK"
        otx_pulses = int(otx.get("pulses", 0) or 0)
        if country == "Unknown" and otx.get("country"):
            country = str(otx["country"])

        shodan = self._lookup_shodan_internetdb_ip(clean_ip, cfg)
        shodan_ok = shodan.get("status") == "OK"
        shodan_ports = shodan.get("ports") or []
        shodan_vulns = shodan.get("vulns") or []
        shodan_tags = shodan.get("tags") or []

        # Tier 3: VirusTotal IP only if both AbuseIPDB and OTX did not respond cleanly
        vt_malicious = 0
        vt_ok = False
        vt_rate_limited = False
        if (not abuse_ok and not otx_ok) and otx_pulses < 3:
            vt = self._lookup_vt_ip(clean_ip, cfg)
            vt_ok = vt.get("status") == "OK"
            vt_malicious = int(vt.get("malicious", 0) or 0)
            vt_rate_limited = bool(vt.get("rate_limited"))

        shodan_bad_tags = any(t in ("compromised", "malware", "botnet", "c2", "cobalt", "doublepulsar") for t in shodan_tags)
        if abuse_score >= 50 or vt_malicious >= 3 or otx_pulses >= 3 or (shodan_bad_tags and (otx_pulses > 0 or abuse_score > 0)):
            verdict = "MALICIOUS"
        elif abuse_score > 0 or vt_malicious > 0 or otx_pulses > 0 or shodan_bad_tags or len(shodan_vulns) > 0:
            verdict = "SUSPICIOUS"
        elif not (abuse_ok or otx_ok or vt_ok) and (
            ab.get("rate_limited") or otx.get("rate_limited") or vt_rate_limited or gn.rate_limited
        ):
            return f"[TI Public IP] {clean_ip}. Rate Limit/Loi API khi tra cuu TI. Status: TI_ERROR / UNKNOWN"
        else:
            verdict = "CLEAN"

        extra_parts = [f"AbuseScore: {abuse_score}%", f"Reports: {total_reports}"]
        if otx_ok:
            extra_parts.append(f"OTX: {otx_pulses} pulses")
        if vt_ok or vt_malicious > 0:
            extra_parts.append(f"VT Malicious: {vt_malicious}")
        if shodan_ok and (shodan_ports or shodan_vulns or shodan_tags):
            tag_lbl = f" tags={','.join(shodan_tags[:2])}" if shodan_tags else ""
            vuln_lbl = f" CVEs={len(shodan_vulns)}" if shodan_vulns else ""
            extra_parts.append(f"Shodan ports={shodan_ports[:3]}{tag_lbl}{vuln_lbl}")

        res = f"[TI Public IP] {clean_ip} ({country}, {isp[:22]}). {', '.join(extra_parts)}. Verdict: {verdict}"[:300]
        if abuse_ok or otx_ok or vt_ok or shodan_ok or gn.clean_answer:
            self._cache_set(cache_key, res, IP_CACHE_TTL_SECONDS)
        return res


