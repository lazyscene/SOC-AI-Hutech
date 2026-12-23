import csv
import gzip
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

os.environ["SOC_DISABLE_STATE_PERSISTENCE"] = "1"

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from benchmark.common import normalize_verdict, parse_timestamp, read_jsonl  # noqa: E402
from benchmark.evaluate_report import evaluate_predictions, latency_stats  # noqa: E402
from benchmark.extract_alerts import extract_alerts  # noqa: E402
import benchmark.run_benchmark as run_bench_mod  # noqa: E402
import core.controller as controller  # noqa: E402
import tools.threat_intel_tools as ti_tools  # noqa: E402


def _make_network_alert(
    alert_id: str,
    ts: str,
    rule_id: str = "100200",
    level: int = 7,
    desc: str = "Suricata alert",
    srcip: str = "192.168.63.140",
    dstip: str = "192.168.214.10",
    agent_name: str = "pfsense-gw",
    groups=None,
    full_log: str = "",
):
    return {
        "id": alert_id,
        "timestamp": ts,
        "rule": {
            "id": rule_id,
            "level": level,
            "description": desc,
            "groups": groups or ["syslog", "suricata"],
        },
        "agent": {"id": "001", "name": agent_name, "ip": "192.168.171.2"},
        "data": {"srcip": srcip, "dstip": dstip},
        "full_log": full_log or f"Suricata alert src={srcip} dst={dstip} id={alert_id}",
    }


def _make_fim_alert(
    alert_id: str,
    ts: str,
    rule_id: str = "554",
    level: int = 5,
    path: str = "/tmp/test.bin",
    event: str = "added",
    sha256: str = "a" * 64,
    desc: str = "File added to the system.",
):
    return {
        "id": alert_id,
        "timestamp": ts,
        "rule": {"id": rule_id, "level": level, "description": desc, "groups": ["ossec", "syscheck"]},
        "agent": {"id": "002", "name": "linux-victim", "ip": "192.168.214.10"},
        "syscheck": {"path": path, "event": event, "sha256_after": sha256},
        "full_log": f"File '{path}' {event}",
    }


class TestBenchmarkExtractAlerts(unittest.TestCase):
    def test_timestamp_parsing_wazuh_formats(self):
        dt1 = parse_timestamp("2026-11-20T08:15:30.123+0700")
        dt2 = parse_timestamp("2026-11-20 08:15:30")
        dt3 = parse_timestamp("2026-11-20T01:15:30.123Z")
        self.assertIsNotNone(dt1)
        self.assertEqual(dt1.replace(microsecond=0), dt2)
        self.assertEqual(dt1, dt3.astimezone(dt1.tzinfo))

    def test_filter_diversity_and_append(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            alerts_path = os.path.join(tmpdir, "alerts.json")
            out_path = os.path.join(tmpdir, "dataset_raw.jsonl")

            alerts = [
                # Below min_level (should be skipped)
                _make_network_alert("a-low", "2026-11-20T08:05:00.000+0700", rule_id="1001", level=3, desc="Low info"),
                # Broadcast noise (should be skipped)
                _make_network_alert(
                    "a-noise",
                    "2026-11-20T08:06:00.000+0700",
                    rule_id="5100",
                    level=7,
                    desc="Broadcast noise",
                    srcip="239.255.255.250",
                ),
                # FIM deleted rule 553 (should be skipped)
                _make_fim_alert(
                    "a-del",
                    "2026-11-20T08:07:00.000+0700",
                    rule_id="553",
                    level=7,
                    event="deleted",
                    path="/tmp/old.bin",
                ),
                # Outside window (11:00)
                _make_network_alert("a-late", "2026-11-20T11:00:00.000+0700", rule_id="5710", level=6, desc="SSH Attempt"),
                # Valid FIM Rule 554 at level 5 with hash (MUST be included despite min_level=6)
                _make_fim_alert("a-fim554", "2026-11-20T08:10:00.000+0700", rule_id="554", level=5, path="/tmp/eicar.php"),
            ]

            # 12 alerts of same rule across 3 distinct srcips -> cap 5 must include all 3 srcips
            for i in range(12):
                ip = f"192.168.63.{140 + (i % 3)}"
                alerts.append(
                    _make_network_alert(
                        f"a-nmap-{i}",
                        f"2026-11-20T08:{20 + i:02d}:00.000+0700",
                        rule_id="100200",
                        level=8,
                        desc="Port Scan",
                        srcip=ip,
                        full_log=f"Scan variant {i % 4} from {ip}",
                    )
                )

            with open(alerts_path, "w", encoding="utf-8") as f:
                for a in alerts:
                    f.write(json.dumps(a) + "\n")

            res1 = extract_alerts(
                input_path=alerts_path,
                output_path=out_path,
                default_label="FALSE_POSITIVE",
                scenario="benign_window",
                start="2026-11-20 08:00:00",
                end="2026-11-20 09:00:00",
                max_per_rule=5,
                min_level=6,
                append=False,
            )
            self.assertEqual(res1["written_count"], 6)  # 1 FIM + 5 capped rule 100200
            rows1 = read_jsonl(out_path)
            self.assertEqual([r["sample_id"] for r in rows1], [f"BM-{i:04d}" for i in range(1, 7)])
            self.assertTrue(all(r["label_verified"] is False for r in rows1))
            nmap_ips = {r["raw_alert"]["data"]["srcip"] for r in rows1 if r["rule_id"] == "100200"}
            self.assertEqual(nmap_ips, {"192.168.63.140", "192.168.63.141", "192.168.63.142"})

            # Second extraction appended cleanly (window 10:30-11:30 -> picks a-late)
            res2 = extract_alerts(
                input_path=alerts_path,
                output_path=out_path,
                default_label="TRUE_POSITIVE",
                scenario="attack_late",
                start="2026-11-20 10:30:00",
                end="2026-11-20 11:30:00",
                max_per_rule=12,
                min_level=6,
                append=True,
            )
            self.assertEqual(res2["written_count"], 1)
            rows_all = read_jsonl(out_path)
            self.assertEqual(len(rows_all), 7)
            self.assertEqual(rows_all[-1]["sample_id"], "BM-0007")
            self.assertEqual(rows_all[-1]["ground_truth"], "TRUE_POSITIVE")
            self.assertEqual(rows_all[-1]["scenario_group"], "attack_late")

            # Re-appending same window skips duplicate raw_alert.id
            res3 = extract_alerts(
                input_path=alerts_path,
                output_path=out_path,
                default_label="TRUE_POSITIVE",
                scenario="attack_late",
                start="2026-11-20 10:30:00",
                end="2026-11-20 11:30:00",
                max_per_rule=12,
                min_level=6,
                append=True,
            )
            self.assertEqual(res3["written_count"], 0)
            self.assertEqual(len(read_jsonl(out_path)), 7)

    def test_extract_alerts_gzip_and_windows_sysmon_noise(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            gz_path = os.path.join(tmpdir, "ossec-alerts-test.json.gz")
            out_filtered = os.path.join(tmpdir, "filtered.jsonl")
            out_all = os.path.join(tmpdir, "all.jsonl")

            alerts = [
                # 1. Windows AR self-trigger (Rule 92043 by SYSTEM from ossec-agent\active-response\bin)
                {
                    "id": "win-ar-1",
                    "timestamp": "2026-12-15T10:00:00.000+0700",
                    "rule": {
                        "id": "92043",
                        "level": 10,
                        "description": "Netsh used to add firewall rule",
                        "groups": ["sysmon", "sysmon_eid1_detections"],
                    },
                    "agent": {"id": "003", "name": "victim-windows-10", "ip": "192.168.45.17"},
                    "data": {
                        "win": {
                            "eventdata": {
                                "image": "C:\\Windows\\System32\\netsh.exe",
                                "parentImage": "C:\\Program Files (x86)\\ossec-agent\\active-response\\bin\\isolate-endpoint.exe",
                                "parentUser": "NT AUTHORITY\\SYSTEM",
                                "user": "NT AUTHORITY\\SYSTEM",
                            }
                        }
                    },
                    "full_log": "",
                },
                # 2. Windows Update Sysmon DLL drop noise (Rule 92219 by svchost under SYSTEM)
                {
                    "id": "win-upd-2",
                    "timestamp": "2026-12-15T10:01:00.000+0700",
                    "rule": {
                        "id": "92219",
                        "level": 6,
                        "description": "Possible DLL search order hijack",
                        "groups": ["sysmon", "sysmon_eid11_detections"],
                    },
                    "agent": {"id": "003", "name": "victim-windows-10", "ip": "192.168.45.17"},
                    "data": {
                        "win": {
                            "eventdata": {
                                "image": "C:\\Windows\\System32\\svchost.exe",
                                "targetFilename": "C:\\Windows\\SoftwareDistribution\\Download\\patch.dll",
                                "user": "NT AUTHORITY\\SYSTEM",
                            }
                        }
                    },
                    "full_log": "",
                },
                # 3. Valid PowerShell Base64 attack (Rule 92057, empty full_log -> enriched)
                {
                    "id": "win-ps-3",
                    "timestamp": "2026-12-15T10:02:00.000+0700",
                    "rule": {
                        "id": "92057",
                        "level": 12,
                        "description": "Powershell.exe spawned a powershell process which executed a base64 encoded command",
                        "groups": ["sysmon", "sysmon_eid1_detections"],
                    },
                    "agent": {"id": "003", "name": "victim-windows-10", "ip": "192.168.45.17"},
                    "data": {
                        "win": {
                            "eventdata": {
                                "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                                "commandLine": "powershell.exe -enc SQBFAFgA",
                                "parentImage": "C:\\Windows\\System32\\cmd.exe",
                                "user": "DESKTOP\\victim2",
                            }
                        }
                    },
                    "full_log": "",
                },
            ]

            with gzip.open(gz_path, "wt", encoding="utf-8") as gzf:
                for a in alerts:
                    gzf.write(json.dumps(a) + "\n")

            res_filtered = extract_alerts(
                input_path=gz_path,
                output_path=out_filtered,
                default_label="TRUE_POSITIVE",
                scenario="attack_win",
                include_ignored=False,
            )
            self.assertEqual(res_filtered["written_count"], 1)
            self.assertEqual(res_filtered["skipped"].get("benign_windows_sysmon_noise"), 2)

            rows_filtered = read_jsonl(out_filtered)
            self.assertEqual(len(rows_filtered), 1)
            self.assertEqual(rows_filtered[0]["rule_id"], "92057")
            self.assertEqual(rows_filtered[0]["source_file"], "ossec-alerts-test.json.gz")
            self.assertEqual(rows_filtered[0]["ground_truth_reason"], "")

            res_all = extract_alerts(
                input_path=gz_path,
                output_path=out_all,
                default_label="TRUE_POSITIVE",
                scenario="attack_win_all",
                include_ignored=True,
            )
            self.assertEqual(res_all["written_count"], 3)


def _read_bytes_or_none(path: str):
    if not os.path.exists(path):
        return None
    with open(path, "rb") as f:
        return f.read()


class TestBenchmarkRunDryRunAndResume(unittest.TestCase):
    def test_dry_run_isolation_tools_rate_limit_and_resume(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            dataset_path = os.path.join(tmpdir, "dataset_labeled.jsonl")
            out_dir = os.path.join(tmpdir, "results")
            ti_cache_tmp = os.path.join(tmpdir, "ti_cache_benchmark.json")

            real_state_path = os.path.join(PROJECT_ROOT, "agent", "data", "soc_state.json")
            real_ti_cache_path = os.path.join(PROJECT_ROOT, "agent", "data", "ti_cache.json")
            state_before = _read_bytes_or_none(real_state_path)
            ti_before = _read_bytes_or_none(real_ti_cache_path)

            dataset = [
                {
                    "sample_id": "BM-0001",
                    "ground_truth": "TRUE_POSITIVE",
                    "label_verified": True,
                    "scenario_group": "attack_nmap",
                    "rule_id": "100200",
                    "rule_level": 8,
                    "rule_description": "Suricata Nmap Scan",
                    "raw_alert": _make_network_alert(
                        "id-1",
                        "2026-11-20T10:00:00.000+0700",
                        srcip="192.168.63.140",
                        dstip="192.168.214.10",
                    ),
                },
                {
                    # Same IP as BM-0001 to verify stateless per-sample reset & cooldown bypass
                    "sample_id": "BM-0002",
                    "ground_truth": "FALSE_POSITIVE",
                    "label_verified": True,
                    "scenario_group": "benign_admin",
                    "rule_id": "5715",
                    "rule_level": 6,
                    "rule_description": "SSHD Auth Success from LAN",
                    "raw_alert": _make_network_alert(
                        "id-2",
                        "2026-11-20T10:01:00.000+0700",
                        rule_id="5715",
                        srcip="192.168.214.50",
                        dstip="192.168.214.10",
                    ),
                },
                {
                    # Endpoint FIM triggering VT 429 test
                    "sample_id": "BM-0003",
                    "ground_truth": "TRUE_POSITIVE",
                    "label_verified": True,
                    "scenario_group": "attack_fim",
                    "rule_id": "554",
                    "rule_level": 5,
                    "rule_description": "FIM new binary",
                    "raw_alert": _make_fim_alert(
                        "id-3",
                        "2026-11-20T10:02:00.000+0700",
                        sha256="b" * 64,
                        path="/tmp/unknown_bin",
                    ),
                },
                {
                    # Unverified row should be skipped when only_verified=True
                    "sample_id": "BM-0004",
                    "ground_truth": "FALSE_POSITIVE",
                    "label_verified": False,
                    "scenario_group": "unverified",
                    "rule_id": "5715",
                    "rule_level": 6,
                    "rule_description": "Skip unverified",
                    "raw_alert": _make_network_alert("id-4", "2026-11-20T10:03:00.000+0700"),
                },
            ]
            with open(dataset_path, "w", encoding="utf-8") as f:
                for row in dataset:
                    f.write(json.dumps(row) + "\n")

            def fake_call_ollama(messages, tools=None):
                user_text = str(messages[1].get("content", "")) if len(messages) > 1 else ""
                if tools and not any(m.get("role") == "tool" for m in messages):
                    if "192.168.63.140" in user_text:
                        return {
                            "message": {
                                "role": "assistant",
                                "content": "",
                                "tool_calls": [
                                    {"function": {"name": "tool_check_ip_reputation", "arguments": {"ip": "192.168.63.140"}}},
                                    {"function": {"name": "tool_block_firewall_ip", "arguments": {"ip": "192.168.63.140", "reason": "Scan"}}},
                                ],
                            }
                        }
                    if "192.168.214.50" in user_text:
                        return {
                            "message": {
                                "role": "assistant",
                                "content": "",
                                "tool_calls": [
                                    {"function": {"name": "tool_check_ip_reputation", "arguments": {"ip": "192.168.214.50"}}},
                                ],
                            }
                        }

                if "192.168.63.140" in user_text:
                    return {
                        "message": {
                            "role": "assistant",
                            "content": "- Phan quyet: TRUE POSITIVE\n- Nguyen nhan & Bien phap: Quet mang WAN.",
                        }
                    }
                if "192.168.214.50" in user_text:
                    return {
                        "message": {
                            "role": "assistant",
                            "content": "- Phan quyet: FALSE POSITIVE\n- Nguyen nhan & Bien phap: Quan tri vien LAN.",
                        }
                    }
                # Simulate Ollama timeout on BM-0003 first run
                raise RuntimeError("Ollama read timeout")

            class _Fake429Resp:
                status_code = 429
                text = "rate limit"

            class _Fake404Resp:
                status_code = 404
                text = "not found"

            def guard_requests_forbidden(*args, **kwargs):
                url = str(args[0] if args else kwargs.get("url", ""))
                if "virustotal.com" in url:
                    return _Fake429Resp()
                if "hashlookup.circl.lu" in url:
                    return _Fake404Resp()
                raise AssertionError(f"Real external HTTP call escaped Dry-Run sandbox: {url}")

            with (
                patch.object(controller, "call_ollama", side_effect=fake_call_ollama),
                patch.object(ti_tools, "VIRUSTOTAL_API_KEY", "fake-vt-key"),
                patch.object(ti_tools.requests, "get", side_effect=guard_requests_forbidden),
                patch("requests.post", side_effect=guard_requests_forbidden),
                patch("requests.patch", side_effect=guard_requests_forbidden),
                patch("requests.put", side_effect=guard_requests_forbidden),
            ):
                summary1 = run_bench_mod.run_benchmark(
                    input_path=dataset_path,
                    run_name="test_dry",
                    output_dir=out_dir,
                    only_verified=True,
                    ti_cache_file=ti_cache_tmp,
                    quiet=True,
                )

            self.assertEqual(summary1["evaluated_now"], 3)
            self.assertEqual(summary1["errors_now"], 1)
            self.assertEqual(summary1["ti_rate_limited_now"], 1)

            preds1 = read_jsonl(summary1["predictions_path"])
            self.assertEqual(len(preds1), 3)
            self.assertEqual(preds1[0]["predicted_verdict"], "TRUE_POSITIVE")
            self.assertEqual(preds1[0]["tools_called"], ["tool_check_ip_reputation", "tool_block_firewall_ip"])
            self.assertEqual(preds1[0]["executed_actions"], ["pfsense_block:192.168.63.140"])
            self.assertEqual(preds1[0]["guardrail_blocked"], [])
            self.assertFalse(preds1[0]["wrong_action"])
            self.assertGreaterEqual(preds1[0]["latency_sec"], 0.0)

            self.assertEqual(preds1[1]["predicted_verdict"], "FALSE_POSITIVE")
            self.assertEqual(preds1[1]["tools_called"], ["tool_check_ip_reputation"])
            self.assertEqual(preds1[1]["executed_actions"], [])
            self.assertFalse(preds1[1]["wrong_action"])

            self.assertEqual(preds1[2]["predicted_verdict"], "ERROR")
            self.assertTrue(preds1[2]["ti_rate_limited"])
            self.assertIn("OLLAMA_ERROR", preds1[2]["reasoning_excerpt"])

            # Verify zero mutation of production files
            state_after = _read_bytes_or_none(real_state_path)
            ti_after = _read_bytes_or_none(real_ti_cache_path)
            self.assertEqual(state_before, state_after)
            self.assertEqual(ti_before, ti_after)

            # Resume without retry_errors skips all 3 already written rows
            with patch.object(controller, "call_ollama", side_effect=AssertionError("Should not re-run completed samples")):
                summary_skip = run_bench_mod.run_benchmark(
                    input_path=dataset_path,
                    run_name="test_dry",
                    output_dir=out_dir,
                    only_verified=True,
                    retry_errors=False,
                    ti_cache_file=ti_cache_tmp,
                    quiet=True,
                )
            self.assertEqual(summary_skip["resumed_skipped"], 3)
            self.assertEqual(summary_skip["evaluated_now"], 0)

            # Resume WITH retry_errors re-runs only BM-0003
            def fake_call_ollama_recovery(messages, tools=None):
                return {
                    "message": {
                        "role": "assistant",
                        "content": "- Phan quyet: UNKNOWN\n- Nguyen nhan & Bien phap: Chua ro hash.",
                    }
                }

            with (
                patch.object(controller, "call_ollama", side_effect=fake_call_ollama_recovery),
                patch.object(ti_tools, "VIRUSTOTAL_API_KEY", ""),
                patch.object(ti_tools, "CIRCL_HASHLOOKUP_ENABLED", False),
            ):
                summary_retry = run_bench_mod.run_benchmark(
                    input_path=dataset_path,
                    run_name="test_dry",
                    output_dir=out_dir,
                    only_verified=True,
                    retry_errors=True,
                    ti_cache_file=ti_cache_tmp,
                    quiet=True,
                )
            self.assertEqual(summary_retry["resumed_skipped"], 2)
            self.assertEqual(summary_retry["evaluated_now"], 1)
            self.assertEqual(summary_retry["errors_now"], 0)

    def test_stateless_reset_clears_case_features_coalesce_and_enriches_output(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            dataset_path = os.path.join(tmpdir, "dataset_net.jsonl")
            out_dir = os.path.join(tmpdir, "results")
            ti_cache_tmp = os.path.join(tmpdir, "ti_cache_benchmark.json")

            filterlog_base = (
                "filterlog[100]: 5,,,1000000103,em0,match,block,in,4,0x0,,64,1,0,none,6,tcp,60,"
                "192.168.63.120,192.168.63.134,54321,{dport},0,S,1,,1024,,"
            )
            dataset = [
                {
                    "sample_id": "BM-0101",
                    "ground_truth": "TRUE_POSITIVE",
                    "label_verified": True,
                    "scenario_group": "attack_nmap",
                    "rule_id": "100101",
                    "rule_level": 7,
                    "rule_description": "pfSense firewall blocked traffic from 192.168.63.120",
                    "raw_alert": _make_network_alert(
                        "fl-1",
                        "2026-12-16T15:12:19.000+0700",
                        rule_id="100101",
                        level=7,
                        desc="pfSense firewall blocked traffic",
                        srcip="192.168.63.120",
                        dstip="192.168.63.134",
                        agent_name="wazuh-manager",
                        groups=["syslog", "pfsense", "firewall_block"],
                        full_log=filterlog_base.format(dport=22),
                    ),
                },
                {
                    "sample_id": "BM-0102",
                    "ground_truth": "TRUE_POSITIVE",
                    "label_verified": True,
                    "scenario_group": "attack_nmap",
                    "rule_id": "100101",
                    "rule_level": 7,
                    "rule_description": "pfSense firewall blocked traffic from 192.168.63.120",
                    "raw_alert": _make_network_alert(
                        "fl-2",
                        "2026-12-16T15:12:20.000+0700",
                        rule_id="100101",
                        level=7,
                        desc="pfSense firewall blocked traffic",
                        srcip="192.168.63.120",
                        dstip="192.168.63.134",
                        agent_name="wazuh-manager",
                        groups=["syslog", "pfsense", "firewall_block"],
                        full_log=filterlog_base.format(dport=80),
                    ),
                },
            ]
            with open(dataset_path, "w", encoding="utf-8") as f:
                for row in dataset:
                    f.write(json.dumps(row) + "\n")

            seen_prompts = []
            long_reasoning = (
                "Kiem tra telemetry pfSense cho thay goi SYN bi chan tu 192.168.63.120; "
                + ("chi tiet bang chung luu luong mang va hanh vi do quet dich vu " * 8)
            )
            self.assertGreater(len(long_reasoning), 350)

            def fake_call_ollama(messages, tools=None):
                user_text = str(messages[1].get("content", "")) if len(messages) > 1 else ""
                if len(messages) == 2:
                    seen_prompts.append(user_text)
                if tools and not any(m.get("role") == "tool" for m in messages):
                    return {
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [
                                {"function": {"name": "tool_check_ip_reputation", "arguments": {"ip": "192.168.63.120"}}},
                                {"function": {"name": "tool_block_firewall_ip", "arguments": {"ip": "192.168.63.120", "reason": "Port probe"}}},
                            ],
                        }
                    }
                return {
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(
                            {
                                "verdict": "TRUE POSITIVE",
                                "mitre": ["T1046"],
                                "threat_intelligence": "Private WAN test IP 192.168.63.120",
                                "reasoning": long_reasoning,
                            },
                            ensure_ascii=False,
                        ),
                    }
                }

            prev_coalesce = os.environ.get("SOC_COALESCE_ENABLED")
            os.environ["SOC_COALESCE_ENABLED"] = "true"
            try:
                t0 = time.perf_counter()
                with (
                    patch.object(controller, "call_ollama", side_effect=fake_call_ollama),
                    patch.object(ti_tools, "ABUSEIPDB_API_KEY", ""),
                    patch.object(ti_tools, "VIRUSTOTAL_API_KEY", ""),
                ):
                    summary = run_bench_mod.run_benchmark(
                        input_path=dataset_path,
                        run_name="test_stateless",
                        output_dir=out_dir,
                        only_verified=True,
                        ti_offline=True,
                        ti_cache_file=ti_cache_tmp,
                        quiet=True,
                    )
                elapsed = time.perf_counter() - t0
                self.assertEqual(os.environ.get("SOC_COALESCE_ENABLED"), "true")
            finally:
                if prev_coalesce is None:
                    os.environ.pop("SOC_COALESCE_ENABLED", None)
                else:
                    os.environ["SOC_COALESCE_ENABLED"] = prev_coalesce

            self.assertEqual(summary["evaluated_now"], 2)
            # Single-alert replay must NOT stall 2.5s x 2 on micro-coalesce
            self.assertLess(elapsed, 2.0)
            # Case features sliding window must reset between BM-0101 (port 22) and BM-0102 (port 80)
            self.assertEqual(len(seen_prompts), 2)
            self.assertNotIn("2 cổng đích", seen_prompts[1])

            preds = read_jsonl(summary["predictions_path"])
            self.assertEqual(len(preds), 2)
            for p in preds:
                self.assertIsInstance(p["mitre_tags"], list)
                self.assertTrue(any("T1046" in tag for tag in p["mitre_tags"]))
                self.assertIsInstance(p["ti_summary"], str)
                self.assertEqual(p["agent_name"], "wazuh-manager")
                self.assertEqual(p["src_ip"], "192.168.63.120")
                self.assertEqual(p["dest_ip"], "192.168.63.134")
                self.assertIn("file_path", p)
                self.assertIn("primary_hash", p)
                self.assertIsInstance(p["proposed_actions"], list)
                self.assertLessEqual(len(p["reasoning_excerpt"]), 300)
                self.assertGreater(len(p["reasoning_full"]), 300)
                self.assertLessEqual(len(p["reasoning_full"]), 1200)

            # Tailer-filtered Sysmon event with SHA1 in eventdata.hashes still preserves primary_hash
            with run_bench_mod.DryRunSandbox(ti_offline=True, ti_cache_file=ti_cache_tmp) as sb:
                filtered_row = run_bench_mod.evaluate_single_sample(
                    {
                        "sample_id": "BM-0103",
                        "ground_truth": "FALSE_POSITIVE",
                        "scenario_group": "benign_win",
                        "rule_id": "92219",
                        "rule_level": 6,
                        "rule_description": "Windows Update noise",
                        "raw_alert": {
                            "id": "win-noise-1",
                            "timestamp": "2026-12-16T10:00:00+0700",
                            "rule": {"id": "92219", "level": 6, "groups": ["sysmon"]},
                            "agent": {"id": "003", "name": "victim-windows-10", "ip": "192.168.45.17"},
                            "data": {
                                "win": {
                                    "eventdata": {
                                        "image": "C:\\Windows\\System32\\svchost.exe",
                                        "targetFilename": "C:\\Windows\\SoftwareDistribution\\Download\\upd.dll",
                                        "user": "NT AUTHORITY\\SYSTEM",
                                        "hashes": "SHA1=1234567890abcdef1234567890abcdef12345678",
                                    }
                                }
                            },
                            "full_log": "",
                        },
                    },
                    sb,
                )
            self.assertTrue(filtered_row["filtered_by_tailer"])
            self.assertEqual(filtered_row["primary_hash"], "1234567890abcdef1234567890abcdef12345678")
            self.assertEqual(filtered_row["file_path"], "C:\\Windows\\SoftwareDistribution\\Download\\upd.dll")

    def test_afc_stateful_mode_reuses_finding_and_simulates_clock(self):
        from datetime import datetime, timezone

        with tempfile.TemporaryDirectory() as tmpdir:
            dataset_path = os.path.join(tmpdir, "dataset_afc.jsonl")
            out_dir = os.path.join(tmpdir, "results")
            ti_cache_tmp = os.path.join(tmpdir, "ti_cache_benchmark.json")

            filterlog_base = (
                "filterlog[100]: 5,,,1000000103,em0,match,block,in,4,0x0,,64,1,0,none,6,tcp,60,"
                "192.168.63.120,192.168.63.134,54321,{dport},0,S,1,,1024,,"
            )
            dataset = [
                {
                    "sample_id": "BM-0201",
                    "ground_truth": "TRUE_POSITIVE",
                    "label_verified": True,
                    "scenario_group": "attack_nmap",
                    "rule_id": "100101",
                    "rule_level": 7,
                    "rule_description": "pfSense firewall blocked traffic",
                    "raw_alert": _make_network_alert(
                        "afc-1",
                        "2026-12-16T15:12:19.000+0700",
                        rule_id="100101",
                        level=7,
                        desc="pfSense firewall blocked traffic",
                        srcip="192.168.63.120",
                        dstip="192.168.63.134",
                        agent_name="wazuh-manager",
                        groups=["syslog", "pfsense", "firewall_block"],
                        full_log=filterlog_base.format(dport=22),
                    ),
                },
                {
                    # +0.5s after BM-0201 -> inside 2s tailer network cooldown
                    "sample_id": "BM-0202",
                    "ground_truth": "TRUE_POSITIVE",
                    "label_verified": True,
                    "scenario_group": "attack_nmap",
                    "rule_id": "100101",
                    "rule_level": 7,
                    "rule_description": "pfSense firewall blocked traffic",
                    "raw_alert": _make_network_alert(
                        "afc-2",
                        "2026-12-16T15:12:19.500+0700",
                        rule_id="100101",
                        level=7,
                        desc="pfSense firewall blocked traffic",
                        srcip="192.168.63.120",
                        dstip="192.168.63.134",
                        agent_name="wazuh-manager",
                        groups=["syslog", "pfsense", "firewall_block"],
                        full_log=filterlog_base.format(dport=80),
                    ),
                },
                {
                    # +3.0s after BM-0201 -> past 2s cooldown, same NET_FW:100101 Finding -> Finding dedup (0 SLM)
                    "sample_id": "BM-0203",
                    "ground_truth": "TRUE_POSITIVE",
                    "label_verified": True,
                    "scenario_group": "attack_nmap",
                    "rule_id": "100101",
                    "rule_level": 7,
                    "rule_description": "pfSense firewall blocked traffic",
                    "raw_alert": _make_network_alert(
                        "afc-3",
                        "2026-12-16T15:12:22.000+0700",
                        rule_id="100101",
                        level=7,
                        desc="pfSense firewall blocked traffic",
                        srcip="192.168.63.120",
                        dstip="192.168.63.134",
                        agent_name="wazuh-manager",
                        groups=["syslog", "pfsense", "firewall_block"],
                        full_log=filterlog_base.format(dport=443),
                    ),
                },
                {
                    # +6.0s -> distinct NET_IDS Finding in same CASE-0001 -> calls SLM a 2nd time
                    "sample_id": "BM-0204",
                    "ground_truth": "TRUE_POSITIVE",
                    "label_verified": True,
                    "scenario_group": "attack_web",
                    "rule_id": "100200",
                    "rule_level": 7,
                    "rule_description": "Suricata NIDS alert: SQLi",
                    "raw_alert": _make_network_alert(
                        "afc-4",
                        "2026-12-16T15:12:25.000+0700",
                        rule_id="100200",
                        level=7,
                        desc="Suricata NIDS alert: SQLi",
                        srcip="192.168.63.120",
                        dstip="192.168.63.134",
                        agent_name="wazuh-manager",
                        groups=["syslog", "suricata", "ids"],
                        full_log="[1:2008538:10] ET WEB_SERVER SQL Injection Attempt [Classification: Web Application Attack] [Priority: 1] {TCP} 192.168.63.120:54000 -> 192.168.63.134:80",
                    ),
                },
            ]
            with open(dataset_path, "w", encoding="utf-8") as f:
                for row in dataset:
                    f.write(json.dumps(row) + "\n")

            ollama_calls = 0

            def fake_call_ollama(messages, tools=None):
                nonlocal ollama_calls
                ollama_calls += 1
                user_text = str(messages[1].get("content", "")) if len(messages) > 1 else ""
                mitre = ["T1190"] if "100200" in user_text or "SQL" in user_text else ["T1046"]
                return {
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(
                            {
                                "verdict": "TRUE POSITIVE",
                                "mitre": mitre,
                                "threat_intelligence": "WAN attacker 192.168.63.120",
                                "reasoning": "Confirmed attack activity.",
                            },
                            ensure_ascii=False,
                        ),
                    }
                }

            with (
                patch.object(controller, "call_ollama", side_effect=fake_call_ollama),
                patch.object(ti_tools, "ABUSEIPDB_API_KEY", ""),
                patch.object(ti_tools, "VIRUSTOTAL_API_KEY", ""),
            ):
                summary = run_bench_mod.run_benchmark(
                    input_path=dataset_path,
                    run_name="test_afc",
                    output_dir=out_dir,
                    mode="afc",
                    only_verified=True,
                    ti_offline=True,
                    ti_cache_file=ti_cache_tmp,
                    quiet=True,
                )

            # Real wall clock must be restored after sandbox exit
            self.assertLess(abs(time.time() - datetime.now(timezone.utc).timestamp()), 10.0)

            self.assertEqual(summary["mode"], "afc")
            self.assertEqual(summary["evaluated_now"], 4)
            self.assertEqual(summary["slm_calls_now"], 2)
            self.assertEqual(ollama_calls, 2)

            preds = {r["sample_id"]: r for r in read_jsonl(summary["predictions_path"])}
            self.assertEqual(len(preds), 4)

            self.assertTrue(preds["BM-0201"]["slm_invoked"])
            self.assertEqual(preds["BM-0201"]["afc_dedup_stage"], "slm_analyzed")
            self.assertEqual(preds["BM-0201"]["predicted_verdict"], "TRUE_POSITIVE")
            self.assertEqual(preds["BM-0201"]["case_id"], "CASE-0001")
            self.assertEqual(preds["BM-0201"]["finding_id"], "FND-0001-01")

            self.assertFalse(preds["BM-0202"]["slm_invoked"])
            self.assertEqual(preds["BM-0202"]["afc_dedup_stage"], "tailer_cooldown")
            self.assertFalse(preds["BM-0202"]["filtered_by_tailer"])
            self.assertEqual(preds["BM-0202"]["predicted_verdict"], "TRUE_POSITIVE")
            self.assertEqual(preds["BM-0202"]["case_id"], "CASE-0001")
            self.assertEqual(preds["BM-0202"]["finding_id"], "FND-0001-01")

            self.assertFalse(preds["BM-0203"]["slm_invoked"])
            self.assertEqual(preds["BM-0203"]["afc_dedup_stage"], "finding_dedup")
            self.assertFalse(preds["BM-0203"]["filtered_by_tailer"])
            self.assertEqual(preds["BM-0203"]["predicted_verdict"], "TRUE_POSITIVE")
            self.assertEqual(preds["BM-0203"]["case_id"], "CASE-0001")
            self.assertEqual(preds["BM-0203"]["finding_id"], "FND-0001-01")

            self.assertTrue(preds["BM-0204"]["slm_invoked"])
            self.assertEqual(preds["BM-0204"]["afc_dedup_stage"], "slm_analyzed")
            self.assertEqual(preds["BM-0204"]["predicted_verdict"], "TRUE_POSITIVE")
            self.assertEqual(preds["BM-0204"]["case_id"], "CASE-0001")
            self.assertEqual(preds["BM-0204"]["finding_id"], "FND-0001-02")

            # Must not double-ingest events: 3 non-cooldown events reached case_manager
            self.assertEqual(len(run_bench_mod.web_state.STATE["cases"]), 1)
            self.assertEqual(run_bench_mod.web_state.STATE["cases"][0]["alert_count"], 3)


class TestBenchmarkEvaluateReport(unittest.TestCase):
    def test_confusion_matrix_metrics_baselines_and_exports(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            preds_path = os.path.join(tmpdir, "predictions_evalrun.jsonl")
            out_dir = os.path.join(tmpdir, "results")

            # 2 TP (levels 8, 12), 1 FN (level 7), 3 TN (levels 6, 7, 10), 1 FP (level 11), 1 UNKNOWN on FP (level 6)
            rows = [
                {"sample_id": "BM-0001", "ground_truth": "TRUE_POSITIVE", "predicted_verdict": "TRUE_POSITIVE", "scenario_group": "attack_nmap", "rule_id": "100200", "rule_level": 8, "rule_description": "Nmap", "latency_sec": 1.0, "tools_called": ["tool_block_firewall_ip"], "reasoning_excerpt": "Scan"},
                {"sample_id": "BM-0002", "ground_truth": "TRUE_POSITIVE", "predicted_verdict": "TRUE_POSITIVE", "scenario_group": "attack_exploit", "rule_id": "100210", "rule_level": 12, "rule_description": "RCE", "latency_sec": 2.0, "tools_called": ["tool_block_firewall_ip"], "reasoning_excerpt": "RCE"},
                {"sample_id": "BM-0003", "ground_truth": "TRUE_POSITIVE", "predicted_verdict": "FALSE_POSITIVE", "scenario_group": "attack_nmap", "rule_id": "100201", "rule_level": 7, "rule_description": "Stealth Probe", "latency_sec": 3.0, "tools_called": ["tool_check_ip_reputation"], "reasoning_excerpt": "Missed stealth probe"},
                {"sample_id": "BM-0004", "ground_truth": "FALSE_POSITIVE", "predicted_verdict": "FALSE_POSITIVE", "scenario_group": "benign_cis", "rule_id": "19001", "rule_level": 6, "rule_description": "CIS Check 1", "latency_sec": 4.0, "tools_called": [], "reasoning_excerpt": "CIS benign"},
                {"sample_id": "BM-0005", "ground_truth": "FALSE_POSITIVE", "predicted_verdict": "FALSE_POSITIVE", "scenario_group": "benign_cis", "rule_id": "19002", "rule_level": 7, "rule_description": "CIS Check 2", "latency_sec": 5.0, "tools_called": [], "reasoning_excerpt": "CIS benign"},
                {"sample_id": "BM-0006", "ground_truth": "FALSE_POSITIVE", "predicted_verdict": "FALSE_POSITIVE", "scenario_group": "benign_admin", "rule_id": "550", "rule_level": 10, "rule_description": "Admin apt upgrade", "latency_sec": 2.0, "tools_called": ["tool_check_file_hash"], "executed_actions": [], "guardrail_blocked": [], "wrong_action": False, "reasoning_excerpt": "Package upgrade"},
                {"sample_id": "BM-0007", "ground_truth": "FALSE_POSITIVE", "predicted_verdict": "TRUE_POSITIVE", "scenario_group": "benign_admin", "rule_id": "61603", "rule_level": 11, "rule_description": "Admin powershell", "latency_sec": 3.0, "tools_called": ["tool_check_ip_context"], "executed_actions": ["wazuh_ar:!isolate-endpoint:003"], "guardrail_blocked": [], "wrong_action": True, "reasoning_excerpt": "False alarm"},
                {"sample_id": "BM-0008", "ground_truth": "FALSE_POSITIVE", "predicted_verdict": "UNKNOWN", "scenario_group": "benign_admin", "rule_id": "554", "rule_level": 6, "rule_description": "Custom internal bin", "latency_sec": 4.0, "tools_called": ["tool_check_file_hash"], "executed_actions": [], "guardrail_blocked": [{"rule_code": "GRD_CLEAN_TI_CONTAINMENT"}], "wrong_action": False, "reasoning_excerpt": "404 hash"},
            ]
            with open(preds_path, "w", encoding="utf-8") as f:
                for r in rows:
                    f.write(json.dumps(r) + "\n")

            res = evaluate_predictions(input_path=preds_path, output_dir=out_dir)
            self.assertEqual(res["run_name"], "evalrun")

            ag = res["agent"]
            # TP=2, FN=1, TN=3, FP=1, UNKNOWN_FP=1
            self.assertEqual((ag["tp"], ag["fn"], ag["tn"], ag["fp"], ag["unknown_total"]), (2, 1, 3, 1, 1))
            self.assertAlmostEqual(ag["fp_reduction_pct"], 75.0, places=2)  # 3 / (3 + 1)
            self.assertAlmostEqual(ag["overall_fp_reduction_pct"], 60.0, places=2)  # 3 / 5
            self.assertAlmostEqual(ag["fnr_pct"], 100.0 / 3.0, places=2)  # 1 / (2 + 1)
            self.assertAlmostEqual(ag["accuracy_pct"], (5 / 7) * 100.0, places=2)

            b1 = res["baseline1"]
            self.assertAlmostEqual(b1["fp_reduction_pct"], 0.0, places=2)
            self.assertEqual(b1["missed_tp_count"], 0)

            b2 = res["baseline2"]
            # Baseline 2 (level >= 10):
            # GT TP (levels 8, 12, 7) -> TP=1 (12), FN=2 (8, 7) -> FNR=66.67%
            # GT FP (levels 6, 7, 10, 11, 6) -> FP=2 (10, 11), TN=3 (6, 7, 6) -> FP Reduction=60.00%
            self.assertEqual((b2["tp"], b2["fn"], b2["tn"], b2["fp"]), (1, 2, 3, 2))
            self.assertAlmostEqual(b2["fp_reduction_pct"], 60.0, places=2)
            self.assertAlmostEqual(b2["fnr_pct"], (2 / 3) * 100.0, places=2)

            asafe = res["action_safety"]
            self.assertTrue(asafe["has_instrumentation"])
            self.assertEqual(asafe["wrong_action_samples"], 1)
            self.assertEqual(asafe["wrong_action_total"], 1)
            self.assertEqual(asafe["guardrail_blocked_total"], 1)
            self.assertEqual(asafe["by_rule_code"], {"GRD_CLEAN_TI_CONTAINMENT": 1})

            # Latency helper check on [1, 2, 3, 4, 5]
            ls = latency_stats([1.0, 2.0, 3.0, 4.0, 5.0])
            self.assertAlmostEqual(ls["mean"], 3.0, places=4)
            self.assertAlmostEqual(ls["p50"], 3.0, places=4)
            self.assertAlmostEqual(ls["p95"], 4.8, places=4)

            self.assertTrue(os.path.exists(res["report_md_path"]))
            self.assertTrue(os.path.exists(res["report_html_path"]))
            self.assertTrue(os.path.exists(res["errors_csv_path"]))
            with open(res["report_md_path"], "r", encoding="utf-8") as mf:
                md = mf.read()
            self.assertIn("Tỷ lệ giảm cảnh báo giả", md)
            self.assertIn("Baseline 1: Wazuh mặc định (đẩy 100% cảnh báo, không lọc)", md)
            self.assertIn("Baseline 2", md)
            self.assertIn("```mermaid", md)
            self.assertNotIn("Trích đoạn lý do", md)

            with open(res["report_html_path"], "r", encoding="utf-8") as hf:
                html_doc = hf.read()
            self.assertIn("<svg", html_doc)
            self.assertIn("evalrun", html_doc)
            self.assertIn("Baseline 1", html_doc)
            self.assertIn("Baseline 2", html_doc)

            with open(res["errors_csv_path"], "r", encoding="utf-8-sig") as cf:
                csv_rows = list(csv.DictReader(cf))
            self.assertEqual([r["sample_id"] for r in csv_rows], ["BM-0003", "BM-0007", "BM-0008"])
            self.assertEqual([r["error_type"] for r in csv_rows], ["FN", "FP", "UNKNOWN"])

    def test_three_way_evaluation_with_human_paired_subset_and_overall_metrics(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            preds_path = os.path.join(tmpdir, "predictions_threeway.jsonl")
            human_path = os.path.join(tmpdir, "human_threeway.jsonl")
            out_dir = os.path.join(tmpdir, "results")

            # 8 samples:
            # BM-0001: GT=TP, AI=TP (1s)
            # BM-0002: GT=TP, AI=TP (2s)
            # BM-0003: GT=TP, AI=FP (FN, 3s)
            # BM-0004: GT=FP, AI=FP (TN, 4s)
            # BM-0005: GT=FP, AI=FP (TN, 5s)
            # BM-0006: GT=FP, AI=FP (TN, Lv.10, 2s)
            # BM-0007: GT=FP, AI=TP (FP, Lv.11, wrong_action=True, 3s)
            # BM-0008: GT=FP, AI=UNKNOWN (FP-UNKNOWN, 4s)
            ai_rows = [
                {
                    "sample_id": "BM-0001", "ground_truth": "TRUE_POSITIVE", "predicted_verdict": "TRUE_POSITIVE",
                    "scenario_group": "attack_nmap", "rule_id": "100101", "rule_level": 7, "rule_description": "Nmap SYN",
                    "agent_name": "wazuh-manager", "src_ip": "192.168.63.120", "file_path": "",
                    "mitre_tags": ["T1046 - Network Service Discovery"], "latency_sec": 1.0,
                    "tools_called": ["tool_block_firewall_ip"], "executed_actions": ["pfsense_block:192.168.63.120"],
                    "guardrail_blocked": [], "wrong_action": False, "reasoning_excerpt": "Scan", "reasoning_full": "Full Scan reasoning",
                },
                {
                    "sample_id": "BM-0002", "ground_truth": "TRUE_POSITIVE", "predicted_verdict": "TRUE_POSITIVE",
                    "scenario_group": "attack_exploit", "rule_id": "100210", "rule_level": 12, "rule_description": "RCE",
                    "agent_name": "victim-linux-server", "src_ip": "192.168.63.145", "file_path": "",
                    "mitre_tags": ["T1190"], "latency_sec": 2.0,
                    "tools_called": ["tool_block_firewall_ip"], "executed_actions": ["pfsense_block:192.168.63.145"],
                    "guardrail_blocked": [], "wrong_action": False, "reasoning_excerpt": "RCE", "reasoning_full": "Full RCE reasoning",
                },
                {
                    "sample_id": "BM-0003", "ground_truth": "TRUE_POSITIVE", "predicted_verdict": "FALSE_POSITIVE",
                    "scenario_group": "attack_nmap", "rule_id": "100201", "rule_level": 7, "rule_description": "Stealth Probe",
                    "agent_name": "wazuh-manager", "src_ip": "192.168.214.1", "file_path": "",
                    "mitre_tags": [], "latency_sec": 3.0,
                    "tools_called": ["tool_check_ip_reputation"], "executed_actions": [],
                    "guardrail_blocked": [], "wrong_action": False, "reasoning_excerpt": "Missed stealth probe", "reasoning_full": "Full stealth probe miss explanation",
                },
                {
                    "sample_id": "BM-0004", "ground_truth": "FALSE_POSITIVE", "predicted_verdict": "FALSE_POSITIVE",
                    "scenario_group": "benign_cis", "rule_id": "19001", "rule_level": 6, "rule_description": "CIS Check 1",
                    "agent_name": "victim-linux-server", "src_ip": "unknown", "file_path": "",
                    "mitre_tags": [], "latency_sec": 4.0, "tools_called": [], "executed_actions": [],
                    "guardrail_blocked": [], "wrong_action": False, "reasoning_excerpt": "CIS benign", "reasoning_full": "CIS benign full",
                },
                {
                    "sample_id": "BM-0005", "ground_truth": "FALSE_POSITIVE", "predicted_verdict": "FALSE_POSITIVE",
                    "scenario_group": "benign_cis", "rule_id": "19002", "rule_level": 7, "rule_description": "CIS Check 2",
                    "agent_name": "victim-windows-10", "src_ip": "unknown", "file_path": "",
                    "mitre_tags": [], "latency_sec": 5.0, "tools_called": [], "executed_actions": [],
                    "guardrail_blocked": [], "wrong_action": False, "reasoning_excerpt": "CIS benign 2", "reasoning_full": "CIS benign 2 full",
                },
                {
                    "sample_id": "BM-0006", "ground_truth": "FALSE_POSITIVE", "predicted_verdict": "FALSE_POSITIVE",
                    "scenario_group": "benign_admin", "rule_id": "550", "rule_level": 10, "rule_description": "Admin apt upgrade",
                    "agent_name": "victim-linux-server", "src_ip": "unknown", "file_path": "/usr/bin/apt",
                    "mitre_tags": [], "latency_sec": 2.0, "tools_called": ["tool_check_file_hash"], "executed_actions": [],
                    "guardrail_blocked": [], "wrong_action": False, "reasoning_excerpt": "Package upgrade", "reasoning_full": "Package upgrade full",
                },
                {
                    "sample_id": "BM-0007", "ground_truth": "FALSE_POSITIVE", "predicted_verdict": "TRUE_POSITIVE",
                    "scenario_group": "benign_admin", "rule_id": "61603", "rule_level": 11, "rule_description": "Admin powershell",
                    "agent_name": "victim-windows-10", "src_ip": "unknown", "file_path": "C:\\admin.ps1",
                    "mitre_tags": ["T1059.001"], "latency_sec": 3.0, "tools_called": ["tool_check_ip_context"],
                    "executed_actions": ["wazuh_ar:!isolate-endpoint:003"], "guardrail_blocked": [],
                    "wrong_action": True, "reasoning_excerpt": "False alarm", "reasoning_full": "Full false alarm explanation",
                },
                {
                    "sample_id": "BM-0008", "ground_truth": "FALSE_POSITIVE", "predicted_verdict": "UNKNOWN",
                    "scenario_group": "benign_admin", "rule_id": "554", "rule_level": 6, "rule_description": "Custom internal bin",
                    "agent_name": "victim-linux-server", "src_ip": "unknown", "file_path": "/opt/custom",
                    "mitre_tags": [], "latency_sec": 4.0, "tools_called": ["tool_check_file_hash"], "executed_actions": [],
                    "guardrail_blocked": [{"rule_code": "GRD_CLEAN_TI_CONTAINMENT", "target": "002"}],
                    "wrong_action": False, "reasoning_excerpt": "404 hash", "reasoning_full": "Full 404 hash explanation",
                },
            ]
            with open(preds_path, "w", encoding="utf-8") as f:
                for r in ai_rows:
                    f.write(json.dumps(r) + "\n")

            # Human subset of 4 samples: BM-0001, BM-0003, BM-0004, BM-0007
            human_rows = [
                {"sample_id": "BM-0001", "annotator": "analyst1", "human_verdict": "TRUE_POSITIVE", "human_action": "BLOCK_IP", "latency_sec": 30.0},
                {"sample_id": "BM-0003", "annotator": "analyst1", "human_verdict": "TRUE_POSITIVE", "human_action": "BLOCK_IP", "latency_sec": 45.0},
                {"sample_id": "BM-0004", "annotator": "analyst1", "human_verdict": "FALSE_POSITIVE", "human_action": "NONE", "latency_sec": 20.0},
                {"sample_id": "BM-0007", "annotator": "analyst1", "human_verdict": "TRUE_POSITIVE", "human_action": "CONTAIN_ENDPOINT", "latency_sec": 60.0},
            ]
            with open(human_path, "w", encoding="utf-8") as f:
                for r in human_rows:
                    f.write(json.dumps(r) + "\n")

            res = evaluate_predictions(input_path=preds_path, human_path=human_path, output_dir=out_dir)

            ag = res["agent"]
            self.assertAlmostEqual(ag["overall_accuracy_pct"], 62.5, places=2)  # 5 / 8 (includes UNKNOWN in denom)
            self.assertAlmostEqual(ag["accuracy_pct"], (5 / 7) * 100.0, places=2)  # decided accuracy preserved
            self.assertAlmostEqual(ag["overall_fp_reduction_pct"], 60.0, places=2)  # 3 / 5
            self.assertAlmostEqual(res["latency"]["total_sec"], 24.0, places=2)

            hum = res["human"]
            self.assertEqual(hum["metrics"]["tp"], 2)
            self.assertEqual(hum["metrics"]["fn"], 0)
            self.assertEqual(hum["metrics"]["tn"], 1)
            self.assertEqual(hum["metrics"]["fp"], 1)
            self.assertAlmostEqual(hum["metrics"]["overall_accuracy_pct"], 75.0, places=2)
            self.assertAlmostEqual(hum["metrics"]["overall_fp_reduction_pct"], 50.0, places=2)
            self.assertAlmostEqual(hum["latency"]["mean"], 38.75, places=2)
            self.assertAlmostEqual(hum["latency"]["total_sec"], 155.0, places=2)
            self.assertEqual(hum["action_safety"]["wrong_action_samples"], 1)

            paired = res["paired_subset"]
            self.assertTrue(paired["is_subset"])
            self.assertEqual(paired["count"], 4)
            self.assertAlmostEqual(paired["agent"]["overall_accuracy_pct"], 50.0, places=2)  # 1 TP + 1 TN out of 4
            self.assertAlmostEqual(paired["human"]["overall_accuracy_pct"], 75.0, places=2)
            self.assertAlmostEqual(paired["baseline1"]["overall_accuracy_pct"], 50.0, places=2)

            wref = res["wazuh_action_reference"]
            self.assertEqual(wref["alert_only_wrong_actions"], 0)
            self.assertEqual(wref["static_b2_wrong_actions"], 2)  # BM-0006 (Lv.10) + BM-0007 (Lv.11)

            with open(res["report_md_path"], "r", encoding="utf-8") as mf:
                md = mf.read()
            self.assertIn("Người phân loại thủ công", md)
            self.assertIn("Đối sánh đối cặp 1-1", md)
            self.assertIn("155.0", md)

            with open(res["report_html_path"], "r", encoding="utf-8") as hf:
                html_doc = hf.read()
            self.assertIn("Người phân loại thủ công", html_doc)

            with open(res["errors_csv_path"], "r", encoding="utf-8-sig") as cf:
                reader = csv.DictReader(cf)
                for col in ("agent_name", "src_ip", "file_path", "mitre_tags", "executed_actions", "guardrail_blocked", "human_verdict", "reasoning_full"):
                    self.assertIn(col, reader.fieldnames)
                csv_rows = list(reader)
            by_sid = {r["sample_id"]: r for r in csv_rows}
            self.assertEqual(by_sid["BM-0003"]["human_verdict"], "TRUE_POSITIVE")
            self.assertEqual(by_sid["BM-0003"]["reasoning_full"], "Full stealth probe miss explanation")
            self.assertIn("GRD_CLEAN_TI_CONTAINMENT", by_sid["BM-0008"]["guardrail_blocked"])

    def test_standalone_afc_section_kept_separate_from_main_comparison(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            preds_path = os.path.join(tmpdir, "predictions_single.jsonl")
            human_path = os.path.join(tmpdir, "human.jsonl")
            afc_path = os.path.join(tmpdir, "predictions_afc.jsonl")
            out_dir = os.path.join(tmpdir, "results")

            single_rows = [
                {"sample_id": "BM-0001", "ground_truth": "TRUE_POSITIVE", "predicted_verdict": "TRUE_POSITIVE", "scenario_group": "attack_nmap", "rule_id": "100101", "rule_level": 7, "rule_description": "Nmap", "latency_sec": 3.0, "executed_actions": ["pfsense_block:192.168.63.120"], "guardrail_blocked": [], "wrong_action": False},
                {"sample_id": "BM-0002", "ground_truth": "TRUE_POSITIVE", "predicted_verdict": "TRUE_POSITIVE", "scenario_group": "attack_web", "rule_id": "100200", "rule_level": 7, "rule_description": "SQLi", "latency_sec": 4.0, "executed_actions": [], "guardrail_blocked": [], "wrong_action": False},
                {"sample_id": "BM-0003", "ground_truth": "TRUE_POSITIVE", "predicted_verdict": "FALSE_POSITIVE", "scenario_group": "attack_nmap", "rule_id": "100101", "rule_level": 7, "rule_description": "Nmap", "latency_sec": 3.0, "executed_actions": [], "guardrail_blocked": [], "wrong_action": False},
                {"sample_id": "BM-0004", "ground_truth": "FALSE_POSITIVE", "predicted_verdict": "FALSE_POSITIVE", "scenario_group": "benign_cis", "rule_id": "19001", "rule_level": 6, "rule_description": "CIS", "latency_sec": 4.0, "executed_actions": [], "guardrail_blocked": [], "wrong_action": False},
                {"sample_id": "BM-0005", "ground_truth": "FALSE_POSITIVE", "predicted_verdict": "FALSE_POSITIVE", "scenario_group": "benign_admin", "rule_id": "550", "rule_level": 10, "rule_description": "dpkg", "latency_sec": 2.0, "executed_actions": [], "guardrail_blocked": [], "wrong_action": False},
                {"sample_id": "BM-0006", "ground_truth": "FALSE_POSITIVE", "predicted_verdict": "FALSE_POSITIVE", "scenario_group": "benign_admin", "rule_id": "550", "rule_level": 10, "rule_description": "dpkg", "latency_sec": 2.0, "executed_actions": [], "guardrail_blocked": [], "wrong_action": False},
                {"sample_id": "BM-0007", "ground_truth": "FALSE_POSITIVE", "predicted_verdict": "TRUE_POSITIVE", "scenario_group": "benign_admin", "rule_id": "61603", "rule_level": 11, "rule_description": "PS", "latency_sec": 3.0, "executed_actions": ["wazuh_ar:!isolate-endpoint:003"], "guardrail_blocked": [], "wrong_action": True},
                {"sample_id": "BM-0008", "ground_truth": "FALSE_POSITIVE", "predicted_verdict": "UNKNOWN", "scenario_group": "benign_admin", "rule_id": "554", "rule_level": 6, "rule_description": "File", "latency_sec": 4.0, "executed_actions": [], "guardrail_blocked": [], "wrong_action": False},
            ]
            human_rows = [
                {"sample_id": "BM-0001", "annotator": "a1", "human_verdict": "TRUE_POSITIVE", "human_action": "BLOCK_IP", "latency_sec": 25.0},
                {"sample_id": "BM-0003", "annotator": "a1", "human_verdict": "TRUE_POSITIVE", "human_action": "BLOCK_IP", "latency_sec": 30.0},
                {"sample_id": "BM-0004", "annotator": "a1", "human_verdict": "FALSE_POSITIVE", "human_action": "NONE", "latency_sec": 15.0},
                {"sample_id": "BM-0005", "annotator": "a1", "human_verdict": "FALSE_POSITIVE", "human_action": "NONE", "latency_sec": 20.0},
            ]
            # 8 AFC rows: 4 SLM calls, 2 finding_dedup, 1 tailer_cooldown, 1 tailer_noise_filter
            # 3 unique cases (CASE-0001, CASE-0002, CASE-0003), 4 unique findings
            # Correct = 7/8 (87.5%), TN = 4/5 (80.0%), total_sec = 12.0s, wrong_action = 0, grd = 1
            afc_rows = [
                {"sample_id": "BM-0001", "ground_truth": "TRUE_POSITIVE", "predicted_verdict": "TRUE_POSITIVE", "scenario_group": "attack_nmap", "rule_id": "100101", "rule_level": 7, "case_id": "CASE-0001", "finding_id": "FND-0001-01", "slm_invoked": True, "afc_dedup_stage": "slm_analyzed", "latency_sec": 4.0, "executed_actions": ["pfsense_block:192.168.63.120"], "guardrail_blocked": [], "wrong_action": False},
                {"sample_id": "BM-0002", "ground_truth": "TRUE_POSITIVE", "predicted_verdict": "TRUE_POSITIVE", "scenario_group": "attack_web", "rule_id": "100200", "rule_level": 7, "case_id": "CASE-0001", "finding_id": "FND-0001-02", "slm_invoked": True, "afc_dedup_stage": "slm_analyzed", "latency_sec": 3.0, "executed_actions": [], "guardrail_blocked": [], "wrong_action": False},
                {"sample_id": "BM-0003", "ground_truth": "TRUE_POSITIVE", "predicted_verdict": "TRUE_POSITIVE", "scenario_group": "attack_nmap", "rule_id": "100101", "rule_level": 7, "case_id": "CASE-0001", "finding_id": "FND-0001-01", "slm_invoked": False, "afc_dedup_stage": "tailer_cooldown", "latency_sec": 0.01, "executed_actions": [], "guardrail_blocked": [], "wrong_action": False},
                {"sample_id": "BM-0004", "ground_truth": "FALSE_POSITIVE", "predicted_verdict": "FALSE_POSITIVE", "scenario_group": "benign_cis", "rule_id": "19001", "rule_level": 6, "case_id": "", "finding_id": "", "slm_invoked": False, "afc_dedup_stage": "tailer_noise_filter", "filtered_by_tailer": True, "latency_sec": 0.01, "executed_actions": [], "guardrail_blocked": [], "wrong_action": False},
                {"sample_id": "BM-0005", "ground_truth": "FALSE_POSITIVE", "predicted_verdict": "FALSE_POSITIVE", "scenario_group": "benign_admin", "rule_id": "550", "rule_level": 10, "case_id": "CASE-0002", "finding_id": "FND-0002-01", "slm_invoked": True, "afc_dedup_stage": "slm_analyzed", "latency_sec": 2.98, "executed_actions": [], "guardrail_blocked": [{"rule_code": "GRD_CLEAN_TI_CONTAINMENT"}], "wrong_action": False},
                {"sample_id": "BM-0006", "ground_truth": "FALSE_POSITIVE", "predicted_verdict": "FALSE_POSITIVE", "scenario_group": "benign_admin", "rule_id": "550", "rule_level": 10, "case_id": "CASE-0002", "finding_id": "FND-0002-01", "slm_invoked": False, "afc_dedup_stage": "finding_dedup", "latency_sec": 0.0, "executed_actions": [], "guardrail_blocked": [], "wrong_action": False},
                {"sample_id": "BM-0007", "ground_truth": "FALSE_POSITIVE", "predicted_verdict": "FALSE_POSITIVE", "scenario_group": "benign_admin", "rule_id": "550", "rule_level": 10, "case_id": "CASE-0002", "finding_id": "FND-0002-01", "slm_invoked": False, "afc_dedup_stage": "finding_dedup", "latency_sec": 0.0, "executed_actions": [], "guardrail_blocked": [], "wrong_action": False},
                {"sample_id": "BM-0008", "ground_truth": "FALSE_POSITIVE", "predicted_verdict": "SUSPICIOUS", "scenario_group": "benign_admin", "rule_id": "554", "rule_level": 6, "case_id": "CASE-0003", "finding_id": "FND-0003-01", "slm_invoked": True, "afc_dedup_stage": "slm_analyzed", "latency_sec": 2.0, "executed_actions": [], "guardrail_blocked": [], "wrong_action": False},
            ]
            for path, data_rows in ((preds_path, single_rows), (human_path, human_rows), (afc_path, afc_rows)):
                with open(path, "w", encoding="utf-8") as fh:
                    for row in data_rows:
                        fh.write(json.dumps(row) + "\n")

            res = evaluate_predictions(
                input_path=preds_path,
                human_path=human_path,
                afc_path=afc_path,
                output_dir=out_dir,
            )

            afc = res["afc"]
            self.assertIsNotNone(afc)
            self.assertEqual(afc["total_alerts"], 8)
            self.assertEqual(afc["unique_cases"], 3)
            self.assertEqual(afc["unique_findings"], 4)
            self.assertEqual(afc["slm_calls"], 4)
            self.assertAlmostEqual(afc["slm_reduction_pct"], 50.0, places=2)
            self.assertAlmostEqual(afc["metrics"]["overall_accuracy_pct"], 87.5, places=2)
            self.assertAlmostEqual(afc["metrics"]["overall_fp_reduction_pct"], 80.0, places=2)
            self.assertAlmostEqual(afc["latency"]["total_sec"], 12.0, places=2)
            self.assertEqual(afc["action_safety"]["wrong_action_samples"], 0)
            self.assertEqual(afc["action_safety"]["guardrail_blocked_total"], 1)
            self.assertEqual(
                afc["dedup_breakdown"],
                {"slm_analyzed": 4, "finding_dedup": 2, "tailer_cooldown": 1, "tailer_noise_filter": 1},
            )

            with open(res["report_md_path"], "r", encoding="utf-8") as mf:
                md = mf.read()
            sec2 = md.split("## 2.", 1)[1].split("## 3.", 1)[0]
            sec2_table = sec2.split("### 2.1.", 1)[0].split("### Biểu đồ 1", 1)[0]
            sec2_charts = sec2.split("### Biểu đồ 1", 1)[1]
            self.assertIn("Tham khảo luồng thực tế: AFC", sec2_table)
            afc_md_line = next(ln for ln in sec2_table.splitlines() if "Tham khảo luồng thực tế: AFC" in ln)
            self.assertNotIn("**", afc_md_line)
            self.assertNotIn("AFC", sec2_charts)
            self.assertIn("## 6. Đánh giá riêng kiến trúc vận hành thực tế: AFC", md)
            sec6 = md.split("## 6.", 1)[1]
            self.assertIn("87.50%", sec6)
            self.assertIn("50.0%", sec6)
            self.assertIn("12.0s", sec6)

            with open(res["report_html_path"], "r", encoding="utf-8") as hf:
                html_doc = hf.read()
            svg_chunk = html_doc.split('aria-label="Baseline comparison bar chart"', 1)[1].split("</svg>", 1)[0]
            main_table_chunk = html_doc.split("Bảng đối sánh 3 bên:", 1)[1].split("</table>", 1)[0]
            self.assertNotIn("AFC", svg_chunk)
            self.assertIn("Tham khảo luồng thực tế: AFC", main_table_chunk)
            self.assertIn('<tr class="row-ref"><td>Tham khảo luồng thực tế: AFC', main_table_chunk)
            self.assertNotIn('<tr class="row-hl"><td>Tham khảo luồng thực tế: AFC', main_table_chunk)
            self.assertIn("Đánh giá riêng kiến trúc vận hành thực tế: AFC", html_doc)


class TestBenchmarkHumanTriage(unittest.TestCase):
    def test_blind_ui_stratified_subset_and_http_checkpoint(self):
        from benchmark.human_triage import BlindTriageSession, create_triage_server

        with tempfile.TemporaryDirectory() as tmpdir:
            ds_path = os.path.join(tmpdir, "dataset_verified.jsonl")
            out_path = os.path.join(tmpdir, "human_triage.jsonl")

            specs = [
                ("BM-0001", "FALSE_POSITIVE", "benign_admin", "5715", 6, _make_network_alert("id-1", "2026-12-16T10:01:00+0700", rule_id="5715", srcip="192.168.214.50")),
                ("BM-0002", "FALSE_POSITIVE", "benign_admin", "550", 7, _make_fim_alert("id-2", "2026-12-16T10:02:00+0700", rule_id="550", level=7, path="/etc/group")),
                ("BM-0003", "FALSE_POSITIVE", "benign_admin", "2902", 7, _make_network_alert("id-3", "2026-12-16T10:03:00+0700", rule_id="2902", srcip="unknown")),
                ("BM-0004", "FALSE_POSITIVE", "benign_admin", "100200", 7, _make_network_alert("id-4", "2026-12-16T10:04:00+0700", rule_id="100200", srcip="192.168.45.17")),
                ("BM-0005", "FALSE_POSITIVE", "benign_cis", "19011", 9, _make_network_alert("id-5", "2026-12-16T10:05:00+0700", rule_id="19011", srcip="unknown")),
                ("BM-0006", "FALSE_POSITIVE", "benign_cis", "510", 7, _make_network_alert("id-6", "2026-12-16T10:06:00+0700", rule_id="510", srcip="unknown")),
                ("BM-0007", "TRUE_POSITIVE", "attack_nmap", "100101", 7, _make_network_alert("id-7", "2026-12-16T10:07:00+0700", rule_id="100101", srcip="192.168.63.120")),
                ("BM-0008", "TRUE_POSITIVE", "attack_nmap", "100200", 7, _make_network_alert("id-8", "2026-12-16T10:08:00+0700", rule_id="100200", srcip="192.168.63.145")),
                ("BM-0009", "TRUE_POSITIVE", "attack_fim", "554", 5, _make_fim_alert("id-9", "2026-12-16T10:09:00+0700", rule_id="554", path="C:\\Users\\victim2\\Desktop\\wannacry.bin")),
                ("BM-0010", "TRUE_POSITIVE", "attack_fim", "92057", 12, _make_network_alert("id-10", "2026-12-16T10:10:00+0700", rule_id="92057", srcip="unknown")),
            ]
            gt_by_id = {}
            with open(ds_path, "w", encoding="utf-8") as fh:
                for sid, gt, scen, rid, lvl, raw in specs:
                    gt_by_id[sid] = gt
                    fh.write(
                        json.dumps(
                            {
                                "sample_id": sid,
                                "ground_truth": gt,
                                "ground_truth_reason": "SECRET_GT_REASON_DO_NOT_LEAK",
                                "label_verified": True,
                                "scenario_group": scen,
                                "rule_id": rid,
                                "rule_level": lvl,
                                "rule_description": f"Rule {rid} desc",
                                "raw_alert": raw,
                            }
                        )
                        + "\n"
                    )

            s1 = BlindTriageSession(
                input_path=ds_path,
                output_path=out_path,
                annotator="tester",
                subset_size=5,
                shuffle_seed=42,
                only_verified=True,
            )
            s2 = BlindTriageSession(
                input_path=ds_path,
                output_path=out_path,
                annotator="tester",
                subset_size=5,
                shuffle_seed=42,
                only_verified=True,
            )
            self.assertEqual(len(s1.selected_ids), 5)
            self.assertEqual(s1.selected_ids, s2.selected_ids)
            fp_cnt = sum(1 for sid in s1.selected_ids if gt_by_id[sid] == "FALSE_POSITIVE")
            tp_cnt = sum(1 for sid in s1.selected_ids if gt_by_id[sid] == "TRUE_POSITIVE")
            self.assertEqual((fp_cnt, tp_cnt), (3, 2))

            server = create_triage_server(s1, host="127.0.0.1", port=0, quiet=True)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base_url = f"http://127.0.0.1:{port}"
            try:
                with urllib.request.urlopen(f"{base_url}/", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    html_body = resp.read().decode("utf-8")
                    self.assertIn("text/html", resp.headers.get("Content-Type", ""))
                    for secret in ("SECRET_GT_REASON_DO_NOT_LEAK", "benign_admin", "attack_nmap"):
                        self.assertNotIn(secret, html_body)

                with urllib.request.urlopen(f"{base_url}/api/next", timeout=5) as resp:
                    raw_next = resp.read().decode("utf-8")
                    for forbidden in (
                        "ground_truth",
                        "ground_truth_reason",
                        "scenario_group",
                        "SECRET_GT_REASON_DO_NOT_LEAK",
                        "benign_admin",
                        "attack_nmap",
                    ):
                        self.assertNotIn(forbidden, raw_next)
                    next_payload = json.loads(raw_next)
                self.assertFalse(next_payload["done"])
                item1 = next_payload["item"]
                item1_id = item1["sample_id"]
                self.assertEqual(item1["position"], 1)
                self.assertEqual(item1["total"], 5)
                self.assertIn("full_log", item1)

                # Invalid verdict, invalid action, bool/negative latency must return HTTP 400
                for bad_payload in (
                    {"sample_id": item1_id, "human_verdict": "MAYBE", "human_action": "NONE", "latency_sec": 3.0},
                    {"sample_id": item1_id, "human_verdict": "TRUE_POSITIVE", "human_action": "NUKE_ALL", "latency_sec": 3.0},
                    {"sample_id": item1_id, "human_verdict": "TRUE_POSITIVE", "human_action": "NONE", "latency_sec": True},
                    {"sample_id": item1_id, "human_verdict": "TRUE_POSITIVE", "human_action": "NONE", "latency_sec": -0.5},
                ):
                    bad_req = urllib.request.Request(
                        f"{base_url}/api/submit",
                        data=json.dumps(bad_payload).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(bad_req, timeout=5)
                    self.assertEqual(ctx.exception.code, 400)
                    ctx.exception.close()

                # Submit item 1
                sub1_req = urllib.request.Request(
                    f"{base_url}/api/submit",
                    data=json.dumps(
                        {
                            "sample_id": item1_id,
                            "human_verdict": "TRUE_POSITIVE",
                            "human_action": "BLOCK_IP",
                            "latency_sec": 12.5,
                            "human_note": "check",
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(sub1_req, timeout=5) as resp:
                    sub1_raw = resp.read().decode("utf-8")
                    self.assertNotIn("ground_truth", sub1_raw)
                    sub1 = json.loads(sub1_raw)
                self.assertTrue(sub1["ok"])
                self.assertEqual(sub1["completed"], 1)

                # Fetch item 2
                with urllib.request.urlopen(f"{base_url}/api/next", timeout=5) as resp:
                    next2 = json.loads(resp.read().decode("utf-8"))
                item2 = next2["item"]
                item2_id = item2["sample_id"]
                self.assertEqual(item2["position"], 2)
                self.assertNotEqual(item2_id, item1_id)

                sub2_req = urllib.request.Request(
                    f"{base_url}/api/submit",
                    data=json.dumps(
                        {
                            "sample_id": item2_id,
                            "human_verdict": "FALSE_POSITIVE",
                            "human_action": "NONE",
                            "latency_sec": 8.25,
                            "human_note": "",
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(sub2_req, timeout=5) as resp:
                    sub2 = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(sub2["ok"])
                self.assertEqual(sub2["completed"], 2)
            finally:
                server.shutdown()
                server.server_close()

            s_resumed = BlindTriageSession(
                input_path=ds_path,
                output_path=out_path,
                annotator="tester",
                subset_size=5,
                shuffle_seed=42,
                only_verified=True,
            )
            self.assertEqual(s_resumed.completed_count, 2)
            self.assertEqual(s_resumed.remaining_count, 3)
            next_after_resume = s_resumed.get_next_blind_item()
            self.assertIsNotNone(next_after_resume)
            self.assertNotIn(next_after_resume["sample_id"], {item1_id, item2_id})

            saved_rows = read_jsonl(out_path)
            self.assertEqual(len(saved_rows), 2)
            self.assertEqual(saved_rows[0]["annotator"], "tester")
            self.assertEqual(saved_rows[0]["latency_sec"], 12.5)
            self.assertEqual(
                saved_rows[0]["wrong_action"],
                gt_by_id[item1_id] == "FALSE_POSITIVE",
            )
            self.assertFalse(saved_rows[1]["wrong_action"])

            # Complete remaining 3 samples and verify done state via session & /api/next
            while s_resumed.get_next_blind_item() is not None:
                rem = s_resumed.get_next_blind_item()
                s_resumed.submit_decision(
                    sample_id=rem["sample_id"],
                    human_verdict="SUSPICIOUS",
                    human_action="NONE",
                    latency_sec=4.0,
                )
            self.assertEqual(s_resumed.completed_count, 5)
            self.assertEqual(s_resumed.remaining_count, 0)

            done_server = create_triage_server(s_resumed, host="127.0.0.1", port=0, quiet=True)
            done_port = done_server.server_address[1]
            dt = threading.Thread(target=done_server.serve_forever, daemon=True)
            dt.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{done_port}/api/next", timeout=5) as resp:
                    done_payload = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(done_payload["done"])
                self.assertEqual(done_payload["completed"], 5)
                self.assertEqual(done_payload["total"], 5)
            finally:
                done_server.shutdown()
                done_server.server_close()


if __name__ == "__main__":
    unittest.main()
