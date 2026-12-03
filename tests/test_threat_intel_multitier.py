"""Tests for Multi-Tier Threat Intelligence Resolver, Budget Guard, MISP feeds, and Benchmark Prewarm."""

import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

os.environ["SOC_DISABLE_STATE_PERSISTENCE"] = "1"

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
AGENT_DIR = os.path.join(PROJECT_ROOT, "agent")
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)


class _FakeClock:
    def __init__(self, initial: float = 1700000000.0):
        self.now = float(initial)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += float(seconds)
        return self.now


class TestProviderBudgetGuard(unittest.TestCase):
    def test_malwarebazaar_budget_caps_and_circuit_breaker_prevent_72h_ban(self):
        from core.threat_intel_resolver import ProviderBudgetGuard

        clock = _FakeClock(1_700_000_000.0)
        guard = ProviderBudgetGuard(clock=clock)

        # Conservative default cap: 10 req/min for MalwareBazaar
        for _ in range(10):
            slot = guard.acquire("malwarebazaar")
            self.assertIsNotNone(slot)
        self.assertIsNone(guard.acquire("malwarebazaar"))

        # Advancing 61s clears the 1-minute window, still under daily cap (150)
        clock.advance(61.0)
        self.assertIsNotNone(guard.acquire("malwarebazaar"))

        # HTTP 429 triggers >= 30 minute cooldown (1800s)
        guard.trip_cooldown("malwarebazaar", status_code=429, detail="rate limited")
        self.assertIsNone(guard.acquire("malwarebazaar"))
        clock.advance(1790.0)
        self.assertIsNone(guard.acquire("malwarebazaar"))
        clock.advance(20.0)
        self.assertIsNotNone(guard.acquire("malwarebazaar"))

        # HTTP 403 / ban warning triggers >= 3 hour cooldown (10800s)
        guard.trip_cooldown("malwarebazaar", status_code=403, detail="blocked 72 hours")
        self.assertIsNone(guard.acquire("malwarebazaar"))
        clock.advance(10790.0)
        self.assertIsNone(guard.acquire("malwarebazaar"))
        clock.advance(20.0)
        self.assertIsNotNone(guard.acquire("malwarebazaar"))

    def test_virustotal_key_pool_rotates_and_respects_daily_cap(self):
        from core.threat_intel_resolver import ProviderBudgetGuard

        clock = _FakeClock(1_700_000_000.0)
        guard = ProviderBudgetGuard(clock=clock)
        keys = ["vt-key-1", "vt-key-2"]

        # Exhaust vt-key-1 minute cap (4/min) -> rotates seamlessly to vt-key-2
        picked = [guard.acquire("virustotal", api_keys=keys) for _ in range(8)]
        self.assertEqual(picked.count("vt-key-1"), 4)
        self.assertEqual(picked.count("vt-key-2"), 4)
        self.assertIsNone(guard.acquire("virustotal", api_keys=keys))

        # After 61s both recover; tripping key-1 on 429 shifts immediately to key-2
        clock.advance(61.0)
        guard.trip_cooldown("virustotal", status_code=429, key="vt-key-1")
        self.assertEqual(guard.acquire("virustotal", api_keys=keys), "vt-key-2")

    def test_hybrid_analysis_budget_cap_200_tier_and_cooldown_recovery(self):
        from core.threat_intel_resolver import ProviderBudgetGuard

        clock = _FakeClock(1_700_000_000.0)
        guard = ProviderBudgetGuard(clock=clock)
        for _ in range(180):
            self.assertEqual(guard.acquire("hybrid_analysis", api_keys=["ha-key"]), "ha-key")
        self.assertIsNone(guard.acquire("hybrid_analysis", api_keys=["ha-key"]))

        clock.advance(61.0)
        self.assertEqual(guard.acquire("hybrid_analysis", api_keys=["ha-key"]), "ha-key")

        guard.trip_cooldown("hybrid_analysis", status_code=429, key="ha-key")
        self.assertIsNone(guard.acquire("hybrid_analysis", api_keys=["ha-key"]))
        clock.advance(905.0)
        self.assertEqual(guard.acquire("hybrid_analysis", api_keys=["ha-key"]), "ha-key")


class _FakeHttpResp:
    def __init__(self, status_code: int, payload=None, text: str = "", headers=None):
        self.status_code = status_code
        self._payload = payload
        self.text = text or (json.dumps(payload) if payload is not None else "")
        self.headers = dict(headers or {})

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload if self._payload is not None else {}


class TestHashWaterfallResolver(unittest.TestCase):
    MALICIOUS_HASH = "a" * 64
    CLEAN_HASH = "b" * 64
    UNKNOWN_HASH = "c" * 64

    def _make_resolver(self, handlers=None, misp_map=None, config=None):
        from core.threat_intel_resolver import ProviderBudgetGuard, ThreatIntelResolver

        clock = _FakeClock(1_700_000_000.0)
        calls = []
        cache_store = {}
        handlers = handlers or {}
        misp_map = misp_map or {}
        cfg = {
            "circl_enabled": True,
            "shodan_enabled": True,
            "hybrid_analysis_api_key": "ha-key",
            "abusech_auth_key": "mb-key",
            "otx_api_key": "otx-key",
            "virustotal_keys": ["vt-key"],
            "abuseipdb_api_key": "abuse-key",
            "greynoise_api_key": "gn-key",
        }
        if config:
            cfg.update(config)

        def fake_get(url, headers=None, params=None, timeout=10):
            calls.append(("GET", url))
            for prefix, fn in handlers.items():
                if prefix in url:
                    return fn("GET", url, headers=headers, params=params)
            return _FakeHttpResp(404)

        def fake_post(url, headers=None, data=None, json=None, timeout=10):
            calls.append(("POST", url))
            for prefix, fn in handlers.items():
                if prefix in url:
                    return fn("POST", url, headers=headers, data=data, json=json)
            return _FakeHttpResp(404)

        def fake_cache_get(key):
            item = cache_store.get(key)
            if item and clock() - item["time"] < item["ttl"]:
                return item["result"]
            return None

        def fake_cache_set(key, result, ttl_seconds=3600):
            cache_store[key] = {"time": clock(), "ttl": ttl_seconds, "result": result}

        resolver = ThreatIntelResolver(
            budget_guard=ProviderBudgetGuard(clock=clock),
            misp_lookup=lambda ind: misp_map.get(ind),
            cache_get=fake_cache_get,
            cache_set=fake_cache_set,
            http_get=fake_get,
            http_post=fake_post,
            config_getter=lambda: dict(cfg),
        )
        return resolver, calls, cache_store, cfg

    def test_misp_hit_short_circuits_with_zero_http_and_7d_cache(self):
        resolver, calls, cache_store, _ = self._make_resolver(
            misp_map={self.MALICIOUS_HASH: {"threat_level": "High", "comment": "Lab Mimikatz"}}
        )
        out = resolver.resolve_hash(self.MALICIOUS_HASH)
        self.assertIn("[TI Hash]", out)
        self.assertIn("Verdict: MALICIOUS", out)
        self.assertEqual(calls, [])
        self.assertEqual(cache_store[f"hash:{self.MALICIOUS_HASH}"]["ttl"], 7 * 86400)

    def test_circl_known_good_short_circuits_clean_and_skips_hybrid_analysis_and_vt(self):
        resolver, calls, cache_store, _ = self._make_resolver(
            handlers={
                "hashlookup.circl.lu": lambda *a, **kw: _FakeHttpResp(
                    200,
                    {
                        "FileName": "cleanmgr.exe",
                        "ProductCode": {"ProductName": "Microsoft Windows"},
                        "hashlookup:trust": 75,
                    },
                )
            }
        )
        out = resolver.resolve_hash(self.CLEAN_HASH)
        self.assertIn("[TI Hash]", out)
        self.assertIn("CIRCL", out)
        self.assertIn("Verdict: CLEAN", out)
        self.assertEqual(len(calls), 1)
        self.assertIn("hashlookup.circl.lu", calls[0][1])
        self.assertEqual(cache_store[f"hash:{self.CLEAN_HASH}"]["ttl"], 7 * 86400)

    def test_circl_known_malicious_or_low_trust_never_false_cleans(self):
        resolver, calls, _, _ = self._make_resolver(
            handlers={
                "hashlookup.circl.lu": lambda *a, **kw: _FakeHttpResp(
                    200,
                    {"FileName": "evil.exe", "hashlookup:trust": 80, "KnownMalicious": ["AbuseCH"]},
                )
            }
        )
        out = resolver.resolve_hash(self.MALICIOUS_HASH)
        self.assertIn("Verdict: MALICIOUS", out)
        self.assertEqual(len(calls), 1)

        # Trust < 50 -> must fall through to Tier 2/3, never return CLEAN
        resolver2, calls2, _, _ = self._make_resolver(
            handlers={
                "hashlookup.circl.lu": lambda *a, **kw: _FakeHttpResp(
                    200, {"FileName": "rare.dll", "hashlookup:trust": 20}
                ),
                "hybrid-analysis.com": lambda *a, **kw: _FakeHttpResp(404),
                "virustotal.com": lambda *a, **kw: _FakeHttpResp(404),
            }
        )
        out2 = resolver2.resolve_hash(self.UNKNOWN_HASH)
        self.assertIn("Verdict: UNKNOWN", out2)
        self.assertEqual(len(calls2), 3)
        self.assertFalse(any("mb-api.abuse.ch" in c[1] or "otx.alienvault.com" in c[1] for c in calls2))

    def test_hybrid_analysis_sha256_overview_malicious_and_clean_skip_vt(self):
        # Malicious sandbox report -> 7d cache, skips VT
        def ha_mal(method, url, headers=None, **kw):
            self.assertEqual(method, "GET")
            self.assertIn("/api/v2/overview/", url)
            self.assertEqual(headers.get("api-key"), "ha-key")
            self.assertEqual(headers.get("User-Agent"), "Falcon Sandbox")
            return _FakeHttpResp(
                200,
                {"verdict": "malicious", "threat_score": 100, "vx_family": "AsyncRAT", "av_detect": 78},
            )

        resolver, calls, cache_store, _ = self._make_resolver(
            handlers={
                "hashlookup.circl.lu": lambda *a, **kw: _FakeHttpResp(404),
                "hybrid-analysis.com": ha_mal,
            }
        )
        out = resolver.resolve_hash(self.MALICIOUS_HASH)
        self.assertIn("[TI Hash]", out)
        self.assertIn("HybridAnalysis", out)
        self.assertIn("AsyncRAT", out)
        self.assertIn("Verdict: MALICIOUS", out)
        self.assertFalse(any("virustotal.com" in c[1] for c in calls))
        self.assertEqual(cache_store[f"hash:{self.MALICIOUS_HASH}"]["ttl"], 7 * 86400)

        # Clean / no specific threat with score 0 -> 7d cache, skips VT
        resolver_clean, calls_clean, cache_clean, _ = self._make_resolver(
            handlers={
                "hashlookup.circl.lu": lambda *a, **kw: _FakeHttpResp(404),
                "hybrid-analysis.com": lambda *a, **kw: _FakeHttpResp(
                    200, {"verdict": "no specific threat", "threat_score": 0, "av_detect": 0}
                ),
            }
        )
        out_clean = resolver_clean.resolve_hash(self.CLEAN_HASH)
        self.assertIn("HybridAnalysis", out_clean)
        self.assertIn("Verdict: CLEAN", out_clean)
        self.assertFalse(any("virustotal.com" in c[1] for c in calls_clean))
        self.assertEqual(cache_clean[f"hash:{self.CLEAN_HASH}"]["ttl"], 7 * 86400)

        # Suspicious gray zone with VT 404 -> preserves SUSPICIOUS, caches 24h
        resolver_susp, _, cache_susp, _ = self._make_resolver(
            handlers={
                "hashlookup.circl.lu": lambda *a, **kw: _FakeHttpResp(404),
                "hybrid-analysis.com": lambda *a, **kw: _FakeHttpResp(
                    200, {"verdict": "suspicious", "threat_score": 40, "av_detect": 5}
                ),
                "virustotal.com": lambda *a, **kw: _FakeHttpResp(404),
            }
        )
        out_susp = resolver_susp.resolve_hash(self.UNKNOWN_HASH)
        self.assertIn("Verdict: SUSPICIOUS", out_susp)
        self.assertEqual(cache_susp[f"hash:{self.UNKNOWN_HASH}"]["ttl"], 86400)

    def test_hybrid_analysis_md5_search_hash_list_and_empty_list(self):
        md5_mal = "d" * 32
        md5_empty = "e" * 32

        def ha_post(method, url, headers=None, data=None, **kw):
            self.assertEqual(method, "POST")
            self.assertIn("/api/v2/search/hash", url)
            if (data or {}).get("hash") == md5_mal:
                return _FakeHttpResp(
                    200,
                    [{"sha256": "f" * 64, "verdict": "malicious", "threat_score": 95, "vx_family": "PonyStealer", "av_detect": 85}],
                )
            return _FakeHttpResp(200, [])

        resolver, calls, _, _ = self._make_resolver(
            handlers={
                "hashlookup.circl.lu": lambda *a, **kw: _FakeHttpResp(404),
                "hybrid-analysis.com": ha_post,
                "virustotal.com": lambda *a, **kw: _FakeHttpResp(404),
            }
        )
        out_mal = resolver.resolve_hash(md5_mal)
        self.assertIn("PonyStealer", out_mal)
        self.assertIn("Verdict: MALICIOUS", out_mal)
        self.assertFalse(any("virustotal.com" in c[1] for c in calls))

        calls.clear()
        out_empty = resolver.resolve_hash(md5_empty)
        self.assertIn("Verdict: UNKNOWN", out_empty)
        self.assertTrue(any("virustotal.com" in c[1] for c in calls))

    def test_hybrid_analysis_rate_limit_header_and_429_trip_cooldown_and_fall_through_to_vt(self):
        resolver, calls, _, _ = self._make_resolver(
            handlers={
                "hashlookup.circl.lu": lambda *a, **kw: _FakeHttpResp(404),
                "hybrid-analysis.com": lambda *a, **kw: _FakeHttpResp(
                    200,
                    {"verdict": "malicious", "threat_score": 90, "vx_family": "RedLine"},
                    headers={"X-RateLimit-Remaining": "0"},
                ),
            }
        )
        out1 = resolver.resolve_hash(self.MALICIOUS_HASH)
        self.assertIn("Verdict: MALICIOUS", out1)

        # Next hash must skip Hybrid Analysis while on X-RateLimit-Remaining=0 cooldown and fall through to VT
        calls.clear()
        out2 = resolver.resolve_hash("d" * 64)
        self.assertFalse(any("hybrid-analysis.com" in c[1] for c in calls))
        self.assertTrue(any("virustotal.com" in c[1] for c in calls))

        # Explicit 429 on Hybrid Analysis falls through to VT immediately
        resolver2, calls2, _, _ = self._make_resolver(
            handlers={
                "hashlookup.circl.lu": lambda *a, **kw: _FakeHttpResp(404),
                "hybrid-analysis.com": lambda *a, **kw: _FakeHttpResp(429, text="limit"),
                "virustotal.com": lambda *a, **kw: _FakeHttpResp(
                    200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 12, "suspicious": 0, "undetected": 58}}}}
                ),
            }
        )
        out3 = resolver2.resolve_hash(self.MALICIOUS_HASH)
        self.assertIn("Verdict: MALICIOUS", out3)
        self.assertTrue(any("virustotal.com" in c[1] for c in calls2))

    def test_vt_rate_limit_without_clean_answer_returns_ti_error_and_does_not_cache(self):
        resolver, _, cache_store, _ = self._make_resolver(
            handlers={
                "hashlookup.circl.lu": lambda *a, **kw: _FakeHttpResp(404),
                "hybrid-analysis.com": lambda *a, **kw: _FakeHttpResp(404),
                "virustotal.com": lambda *a, **kw: _FakeHttpResp(429, text="rate limit"),
            }
        )
        out = resolver.resolve_hash(self.UNKNOWN_HASH)
        self.assertIn("TI_ERROR / UNKNOWN", out)
        self.assertNotIn(f"hash:{self.UNKNOWN_HASH}", cache_store)

    def test_all_clean_404_caches_unknown_for_24h(self):
        resolver, _, cache_store, _ = self._make_resolver(
            handlers={
                "hashlookup.circl.lu": lambda *a, **kw: _FakeHttpResp(404),
                "hybrid-analysis.com": lambda *a, **kw: _FakeHttpResp(404),
                "virustotal.com": lambda *a, **kw: _FakeHttpResp(404),
            }
        )
        out = resolver.resolve_hash(self.UNKNOWN_HASH)
        self.assertIn("404 Not Found", out)
        self.assertIn("Verdict: UNKNOWN", out)
        self.assertEqual(cache_store[f"hash:{self.UNKNOWN_HASH}"]["ttl"], 86400)


class TestIpWaterfallResolver(unittest.TestCase):
    def _make_resolver(self, handlers=None, misp_map=None, config=None):
        helper = TestHashWaterfallResolver()
        return helper._make_resolver(handlers=handlers, misp_map=misp_map, config=config)

    def test_public_ip_misp_hit_short_circuits_with_zero_http(self):
        resolver, calls, cache_store, _ = self._make_resolver(
            misp_map={"185.220.101.44": {"threat_level": "High", "comment": "[Feodo Tracker] C2"}}
        )
        out = resolver.resolve_ip("185.220.101.44")
        self.assertIn("[TI Public IP]", out)
        self.assertIn("Verdict: MALICIOUS", out)
        self.assertEqual(calls, [])
        self.assertEqual(cache_store["ip:185.220.101.44"]["ttl"], 6 * 3600)

    def test_greynoise_benign_riot_short_circuits_clean(self):
        resolver, calls, _, _ = self._make_resolver(
            handlers={
                "api.greynoise.io": lambda *a, **kw: _FakeHttpResp(
                    200,
                    {"ip": "8.8.8.8", "riot": True, "classification": "benign", "name": "Google Public DNS"},
                )
            }
        )
        out = resolver.resolve_ip("8.8.8.8")
        self.assertIn("[TI Public IP]", out)
        self.assertIn("GreyNoise", out)
        self.assertIn("Verdict: CLEAN", out)
        self.assertEqual(len(calls), 1)
        self.assertIn("api.greynoise.io", calls[0][1])

    def test_abuseipdb_high_score_short_circuits_without_vt(self):
        resolver, calls, _, _ = self._make_resolver(
            handlers={
                "api.greynoise.io": lambda *a, **kw: _FakeHttpResp(404),
                "api.abuseipdb.com": lambda *a, **kw: _FakeHttpResp(
                    200,
                    {"data": {"abuseConfidenceScore": 92, "totalReports": 41, "countryCode": "RU", "isp": "EvilHost"}},
                ),
            }
        )
        out = resolver.resolve_ip("45.155.205.9")
        self.assertIn("Verdict: MALICIOUS", out)
        self.assertIn("AbuseScore: 92%", out)
        self.assertFalse(any("virustotal.com" in c[1] for c in calls))

    def test_abuseipdb_429_falls_back_to_otx_and_shodan_internetdb_without_vt(self):
        resolver, calls, _, _ = self._make_resolver(
            handlers={
                "api.greynoise.io": lambda *a, **kw: _FakeHttpResp(404),
                "api.abuseipdb.com": lambda *a, **kw: _FakeHttpResp(429, text="rate limit"),
                "otx.alienvault.com": lambda *a, **kw: _FakeHttpResp(
                    200, {"pulse_info": {"count": 2, "pulses": [{"name": "Mirai"}]}, "country_code": "NL"}
                ),
                "internetdb.shodan.io": lambda *a, **kw: _FakeHttpResp(
                    200, {"ports": [22, 443, 8443], "vulns": ["CVE-2024-0001"], "tags": ["compromised"]}
                ),
            }
        )
        out = resolver.resolve_ip("91.214.124.5")
        self.assertIn("OTX:", out)
        self.assertIn("Shodan", out)
        self.assertTrue("Verdict: MALICIOUS" in out or "Verdict: SUSPICIOUS" in out)
        self.assertFalse(any("virustotal.com" in c[1] for c in calls))

    def test_vt_ip_runs_only_when_abuseipdb_and_otx_both_fail(self):
        resolver, calls, cache_store, _ = self._make_resolver(
            handlers={
                "api.greynoise.io": lambda *a, **kw: _FakeHttpResp(404),
                "api.abuseipdb.com": lambda *a, **kw: _FakeHttpResp(429, text="rate limit"),
                "otx.alienvault.com": lambda *a, **kw: _FakeHttpResp(429, text="rate limit"),
                "internetdb.shodan.io": lambda *a, **kw: _FakeHttpResp(404),
                "virustotal.com": lambda *a, **kw: _FakeHttpResp(
                    200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 5}}}}
                ),
            }
        )
        out = resolver.resolve_ip("45.83.220.77")
        self.assertTrue(any("virustotal.com" in c[1] for c in calls))
        self.assertIn("Verdict: MALICIOUS", out)
        self.assertIn("ip:45.83.220.77", cache_store)


class TestThreatIntelToolsSeam(unittest.TestCase):
    def setUp(self):
        import tools.threat_intel_tools as ti_tools

        ti_tools.TI_CACHE.clear()
        if hasattr(ti_tools, "reset_ti_budgets"):
            ti_tools.reset_ti_budgets()

    def test_adaptive_cache_ttl_and_legacy_entry_compatibility(self):
        import time
        import tools.threat_intel_tools as ti_tools

        # Legacy entry without explicit ttl respects global CACHE_TTL_SECONDS
        ti_tools.TI_CACHE["hash:legacy"] = {"time": time.time() - 100, "result": "LEGACY_OK"}
        self.assertEqual(ti_tools.get_cached("hash:legacy"), "LEGACY_OK")

        # Entry stored with 7-day TTL stays valid past default 1h window
        with tempfile.NamedTemporaryFile(suffix=".json") as tmp:
            with patch.object(ti_tools, "CACHE_FILE_PATH", tmp.name):
                ti_tools.set_cached("hash:long", "LONG_OK", ttl_seconds=7 * 86400)
                ti_tools.TI_CACHE["hash:long"]["time"] = time.time() - 7200
                self.assertEqual(ti_tools.get_cached("hash:long"), "LONG_OK")

                # Expired short TTL misses cleanly
                ti_tools.set_cached("hash:short", "SHORT_OK", ttl_seconds=60)
                ti_tools.TI_CACHE["hash:short"]["time"] = time.time() - 120
                self.assertIsNone(ti_tools.get_cached("hash:short"))

    def test_public_tools_delegate_through_multitier_and_preserve_parser_contracts(self):
        import core.parsers as parsers
        import tools.threat_intel_tools as ti_tools
        from web.state import STATE

        sample_hash = "e" * 64
        with (
            tempfile.NamedTemporaryFile(suffix=".json") as tmp,
            patch.object(ti_tools, "CACHE_FILE_PATH", tmp.name),
            patch.object(ti_tools, "CIRCL_HASHLOOKUP_ENABLED", True),
            patch.object(ti_tools, "SHODAN_INTERNETDB_ENABLED", True),
            patch.object(
                ti_tools.requests,
                "get",
                side_effect=lambda url, **kw: _FakeHttpResp(
                    200, {"FileName": "notepad.exe", "hashlookup:trust": 85}
                )
                if "hashlookup.circl.lu" in url
                else _FakeHttpResp(404),
            ),
        ):
            out = ti_tools.tool_check_file_hash(sample_hash)
            self.assertIn("[TI Hash]", out)
            self.assertIn("Verdict: CLEAN", out)
            self.assertEqual(parsers.parse_verdict("", ti_summary=out, is_fim=True), "FALSE POSITIVE")
            self.assertIn("[TI Hash]", parsers.extract_ti_summary([{"name": "tool_check_file_hash", "content": out}]))
            self.assertIn("health", {"health": ti_tools.get_ti_provider_health()})

        # Public IP tool preserves pfSense memory tag when IP is in SOC_BLOCKLIST
        prev_blocked = list(STATE["stats"].get("blocked_ips", []))
        STATE["stats"]["blocked_ips"] = ["45.155.205.55"]
        try:
            with (
                tempfile.NamedTemporaryFile(suffix=".json") as tmp,
                patch.object(ti_tools, "CACHE_FILE_PATH", tmp.name),
                patch.object(ti_tools, "GREYNOISE_API_KEY", ""),
                patch.object(ti_tools, "ABUSEIPDB_API_KEY", "ab-key"),
                patch.object(ti_tools, "OTX_API_KEY", ""),
                patch.object(ti_tools, "SHODAN_INTERNETDB_ENABLED", False),
                patch.object(
                    ti_tools.requests,
                    "get",
                    return_value=_FakeHttpResp(
                        200, {"data": {"abuseConfidenceScore": 90, "totalReports": 15, "countryCode": "DE", "isp": "Bad"}}
                    ),
                ),
            ):
                ip_out = ti_tools.tool_check_ip_reputation("45.155.205.55")
                self.assertIn("[TI Public IP]", ip_out)
                self.assertIn("[pfSense: ĐÃ CHẶN trong SOC_BLOCKLIST]", ip_out)
        finally:
            STATE["stats"]["blocked_ips"] = prev_blocked


class TestMispVaultBulkFeedCooldown(unittest.TestCase):
    def test_abusech_bulk_feeds_respect_60min_cooldown_and_optional_auth_key(self):
        import core.misp_vault as mv

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_db = os.path.join(tmpdir, "misp_test.db")
            tmp_legacy = os.path.join(tmpdir, "legacy_missing.json")
            called_urls = []

            def fake_get(url, headers=None, timeout=12):
                called_urls.append(("GET", url, headers or {}))
                if "bazaar.abuse.ch/export/txt/sha256/recent" in url:
                    return _FakeHttpResp(
                        200,
                        text="# comment\n" + ("f" * 64) + "\n" + ("1" * 64) + "\nnot_a_hash\n",
                    )
                if "feodotracker" in url:
                    return _FakeHttpResp(200, [{"ip_address": "185.10.20.30", "malware": "QakBot"}])
                if "urlhaus" in url or "malware-filter" in url:
                    return _FakeHttpResp(200, {})
                if "ipsum" in url:
                    return _FakeHttpResp(200, text="# header\n")
                return _FakeHttpResp(404)

            def fake_post(url, headers=None, json=None, timeout=12):
                called_urls.append(("POST", url, headers or {}))
                if "threatfox-api.abuse.ch" in url:
                    return _FakeHttpResp(
                        200,
                        {
                            "query_status": "ok",
                            "data": [
                                {"ioc_type": "sha256_hash", "ioc": "2" * 64, "malware": "Lumma", "threat_type": "payload"},
                                {"ioc_type": "ip:port", "ioc": "194.26.135.12:443", "malware": "CobaltStrike"},
                            ],
                        },
                    )
                return _FakeHttpResp(404)

            with (
                patch.object(mv, "DB_PATH", tmp_db),
                patch.object(mv, "LEGACY_JSON_PATH", tmp_legacy),
                patch.object(mv.requests, "get", side_effect=fake_get),
                patch.object(mv.requests, "post", side_effect=fake_post),
            ):
                mv.init_misp_vault()

                # Without ABUSECH_AUTH_KEY: authenticated ThreatFox & MalwareBazaar bulk endpoints are skipped
                with patch.dict(os.environ, {"ABUSECH_AUTH_KEY": ""}, clear=False):
                    mv.fetch_open_misp_feeds()
                self.assertFalse(any("threatfox-api.abuse.ch" in u or "bazaar.abuse.ch" in u for _, u, _ in called_urls))

                # With ABUSECH_AUTH_KEY: ingests ThreatFox + MalwareBazaar hashes & strips ip:port cleanly
                called_urls.clear()
                with patch.dict(os.environ, {"ABUSECH_AUTH_KEY": "secret-mb-key"}, clear=False):
                    res1 = mv.fetch_open_misp_feeds()
                self.assertTrue(any("threatfox-api.abuse.ch" in u for _, u, _ in called_urls))
                self.assertTrue(any("bazaar.abuse.ch/export/txt/sha256/recent" in u for _, u, _ in called_urls))
                self.assertIsNotNone(mv.query_ioc_vault("f" * 64))
                self.assertIsNotNone(mv.query_ioc_vault("2" * 64))
                self.assertIsNotNone(mv.query_ioc_vault("194.26.135.12"))
                self.assertGreaterEqual(res1["total_in_db"], 4)

                # Immediate second sync skips ThreatFox & MalwareBazaar recent due to persistent 60-min cooldown
                called_urls.clear()
                with patch.dict(os.environ, {"ABUSECH_AUTH_KEY": "secret-mb-key"}, clear=False):
                    res2 = mv.fetch_open_misp_feeds()
                self.assertFalse(any("threatfox-api.abuse.ch" in u or "bazaar.abuse.ch" in u for _, u, _ in called_urls))
                self.assertTrue(any("cooldown" in s.lower() for s in res2["sources"]))


class TestBenchmarkOfflineAndPrewarm(unittest.TestCase):
    def test_dry_run_sandbox_ti_offline_blocks_all_external_tiers(self):
        import benchmark.run_benchmark as run_bench_mod
        import tools.threat_intel_tools as ti_tools

        def forbid_http(*args, **kwargs):
            raise AssertionError(f"Unexpected external HTTP call in ti_offline mode: {args} {kwargs}")

        with tempfile.TemporaryDirectory() as tmpdir:
            cache_tmp = os.path.join(tmpdir, "bench_cache.json")
            with (
                patch.object(ti_tools, "HYBRID_ANALYSIS_API_KEY", "fake-ha", create=True),
                patch.object(ti_tools.requests, "get", side_effect=forbid_http),
                patch.object(ti_tools.requests, "post", side_effect=forbid_http),
                run_bench_mod.DryRunSandbox(ti_offline=True, ti_cache_file=cache_tmp),
            ):
                hash_out = ti_tools.tool_check_file_hash("7" * 64)
                ip_out = ti_tools.tool_check_ip_reputation("45.155.205.77")
                self.assertIn("[TI Hash]", hash_out)
                self.assertIn("Verdict: UNKNOWN", hash_out)
                self.assertIn("[TI Public IP]", ip_out)
                self.assertIn("Verdict: CLEAN", ip_out)

    def test_prewarm_extracts_unique_iocs_resumes_and_supports_dry_run(self):
        from benchmark.prewarm_ti_cache import extract_unique_iocs, prewarm_cache
        import tools.threat_intel_tools as ti_tools

        empty_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        rows = [
            {
                "sample_id": "S1",
                "raw_alert": {
                    "syscheck": {"sha256_after": "9" * 64, "md5_after": "8" * 32},
                    "data": {"srcip": "192.168.63.140", "dstip": "8.8.8.8"},
                },
            },
            {
                "sample_id": "S2",
                "raw_alert": {
                    "syscheck": {"sha256_after": empty_sha256},
                    "data": {"win": {"eventdata": {"hashes": f"SHA256={'9'*64},MD5={'a'*32}"}}},
                },
            },
        ]
        hashes, ips = extract_unique_iocs(rows)
        self.assertEqual(hashes, ["9" * 64, "8" * 32, "a" * 32])
        self.assertEqual(ips, ["8.8.8.8"])

        with tempfile.TemporaryDirectory() as tmpdir:
            jsonl_path = os.path.join(tmpdir, "data.jsonl")
            cache_path = os.path.join(tmpdir, "ti_cache_benchmark.json")
            prod_cache_stub = os.path.join(tmpdir, "prod_ti_cache.json")
            with open(jsonl_path, "w", encoding="utf-8") as fh:
                for row in rows:
                    fh.write(json.dumps(row) + "\n")

            # Dry run makes zero HTTP calls
            with (
                patch.object(ti_tools, "CACHE_FILE_PATH", prod_cache_stub),
                patch.object(ti_tools.requests, "get", side_effect=AssertionError("dry_run must not call HTTP")),
                patch.object(ti_tools.requests, "post", side_effect=AssertionError("dry_run must not call HTTP")),
            ):
                dry_summary = prewarm_cache([jsonl_path], cache_file=cache_path, dry_run=True, quiet=True)
            self.assertEqual(dry_summary["unique_hashes"], 3)
            self.assertEqual(dry_summary["unique_ips"], 1)
            self.assertEqual(dry_summary["resolved_now"], 0)
            self.assertFalse(os.path.exists(cache_path))

            # Live run resolves uncached IOCs and writes temp cache; second run resumes (skips all)
            http_calls = []

            def fake_get(url, **kw):
                http_calls.append(url)
                if "hashlookup.circl.lu" in url:
                    return _FakeHttpResp(200, {"FileName": "sys.exe", "hashlookup:trust": 80})
                if "api.greynoise.io" in url:
                    return _FakeHttpResp(200, {"riot": True, "classification": "benign"})
                if "internetdb.shodan.io" in url:
                    return _FakeHttpResp(404)
                return _FakeHttpResp(404)

            with (
                patch.object(ti_tools, "CACHE_FILE_PATH", prod_cache_stub),
                patch.object(ti_tools, "GREYNOISE_API_KEY", "gn-test"),
                patch.object(ti_tools.requests, "get", side_effect=fake_get),
                patch.object(ti_tools.requests, "post", return_value=_FakeHttpResp(200, {"query_status": "hash_not_found"})),
            ):
                live1 = prewarm_cache([jsonl_path], cache_file=cache_path, delay=0.0, quiet=True)
                self.assertEqual(live1["resolved_now"], 4)
                self.assertTrue(os.path.exists(cache_path))

                http_calls.clear()
                live2 = prewarm_cache([jsonl_path], cache_file=cache_path, delay=0.0, quiet=True)
                self.assertEqual(live2["skipped_cached"], 4)
                self.assertEqual(live2["resolved_now"], 0)
                self.assertEqual(http_calls, [])


if __name__ == "__main__":
    unittest.main()
