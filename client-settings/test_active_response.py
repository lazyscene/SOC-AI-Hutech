#!/usr/bin/env python3
"""
Shared Wazuh Active Response E2E verification script for Linux (Agent 002) and Windows (Agent 003).
Reads credentials from environment variables or repository .env (no hardcoded secrets).
"""

import argparse
import json
import os
import sys
import time
from typing import Dict, List, Optional, Tuple
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def load_dotenv_into_env(dotenv_path: str) -> None:
    if not os.path.isfile(dotenv_path):
        return
    with open(dotenv_path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val


def get_wazuh_token(api_url: str, username: str, password: str) -> str:
    resp = requests.post(
        f"{api_url}/security/user/authenticate?raw=true",
        auth=(username, password),
        verify=False,
        timeout=10,
    )
    resp.raise_for_status()
    return resp.text.strip()


def fetch_agents(api_url: str, token: str) -> Dict[str, dict]:
    resp = requests.get(
        f"{api_url}/agents",
        headers={"Authorization": f"Bearer {token}"},
        verify=False,
        timeout=10,
    )
    resp.raise_for_status()
    items = resp.json().get("data", {}).get("affected_items", [])
    return {str(item.get("id")): item for item in items if item.get("id")}


def is_windows_agent_info(agent_info: Optional[dict]) -> bool:
    if not isinstance(agent_info, dict):
        return False
    os_info = agent_info.get("os") or {}
    platform = str(os_info.get("platform") or "").lower()
    os_name = str(os_info.get("name") or "").lower()
    return "windows" in platform or "windows" in os_name


def resolve_command_name(base_cmd: str, is_windows: bool, suffix_mode: str) -> str:
    cmd = base_cmd if base_cmd.startswith("!") else f"!{base_cmd}"
    if suffix_mode == "never":
        return cmd[:-4] if cmd.lower().endswith(".exe") else cmd
    if suffix_mode == "always":
        return cmd if cmd.lower().endswith(".exe") else f"{cmd}.exe"
    if is_windows and not cmd.lower().endswith(".exe"):
        return f"{cmd}.exe"
    return cmd


def dispatch_ar(
    api_url: str,
    token: str,
    agent_id: str,
    command: str,
    arguments: Optional[List[str]] = None,
) -> Tuple[int, dict]:
    resp = requests.put(
        f"{api_url}/active-response?agents_list={agent_id}",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        json={
            "command": command,
            "arguments": [str(a) for a in (arguments or [])],
        },
        verify=False,
        timeout=10,
    )
    try:
        body = resp.json()
    except Exception:
        body = {"raw": resp.text}
    return resp.status_code, body


def main() -> int:
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    load_dotenv_into_env(os.path.join(repo_root, ".env"))

    parser = argparse.ArgumentParser(description="Shared Wazuh Active Response E2E verifier")
    parser.add_argument("--api-url", default=os.environ.get("WAZUH_API_URL", "https://127.0.0.1:55000"))
    parser.add_argument("--username", default=os.environ.get("WAZUH_API_USERNAME", "wazuh-wui"))
    parser.add_argument("--password", default=os.environ.get("WAZUH_API_PASSWORD", ""))
    parser.add_argument("--agent", default="all", help="Target agent ID: 002, 003, or all")
    parser.add_argument("--check-agents", action="store_true", help="Only list Wazuh agent statuses and exit")
    parser.add_argument("--win-exe-suffix", choices=["auto", "always", "never"], default="never")
    parser.add_argument("--quarantine-file", default="", help="Path to file to quarantine via !quarantine-file")
    parser.add_argument("--restore-file", default="", help="Path to file to restore via !restore-file")
    parser.add_argument("--kill-target", default="", help="PID or process name to terminate via !kill-process")
    parser.add_argument("--include-isolation", action="store_true", help="Run isolate-endpoint then unisolate-endpoint")
    parser.add_argument("--isolation-hold-seconds", type=int, default=4)
    parser.add_argument("--wait-seconds", type=float, default=2.5)
    args = parser.parse_args()

    if not args.password:
        print("ERROR: Missing WAZUH_API_PASSWORD (set in .env, env var, or --password).", file=sys.stderr)
        return 2

    api_url = args.api_url.rstrip("/")
    token = get_wazuh_token(api_url, args.username, args.password)
    agents = fetch_agents(api_url, token)

    if args.check_agents:
        for aid in sorted(agents):
            info = agents[aid]
            os_name = (info.get("os") or {}).get("name", "unknown")
            print(f"Agent {aid} ({info.get('name', '?')}): status={info.get('status')} os={os_name}")
        return 0

    target_agents = ["002", "003"] if args.agent.lower() == "all" else [args.agent.strip()]
    any_error = False

    for aid in target_agents:
        info = agents.get(aid)
        if not info:
            print(f"[SKIP] Agent {aid} not found on Wazuh Manager.")
            any_error = True
            continue
        is_win = is_windows_agent_info(info)
        print(f"=== Agent {aid} ({info.get('name')}) | status={info.get('status')} | windows={is_win} ===")

        if args.quarantine_file:
            cmd = resolve_command_name("!quarantine-file", is_win, args.win_exe_suffix)
            code, body = dispatch_ar(api_url, token, aid, cmd, ["quarantine", args.quarantine_file])
            print(f"  [quarantine-file] {cmd} -> HTTP {code} | {json.dumps(body, ensure_ascii=False)}")
            if code != 200 or body.get("error"):
                any_error = True
            time.sleep(args.wait_seconds)

        if args.restore_file:
            cmd = resolve_command_name("!restore-file", is_win, args.win_exe_suffix)
            code, body = dispatch_ar(api_url, token, aid, cmd, ["restore", args.restore_file])
            print(f"  [restore-file] {cmd} -> HTTP {code} | {json.dumps(body, ensure_ascii=False)}")
            if code != 200 or body.get("error"):
                any_error = True
            time.sleep(args.wait_seconds)

        if args.kill_target:
            cmd = resolve_command_name("!kill-process", is_win, args.win_exe_suffix)
            code, body = dispatch_ar(api_url, token, aid, cmd, ["kill", args.kill_target])
            print(f"  [kill-process] {cmd} -> HTTP {code} | {json.dumps(body, ensure_ascii=False)}")
            if code != 200 or body.get("error"):
                any_error = True
            time.sleep(args.wait_seconds)

        if args.include_isolation:
            iso_cmd = resolve_command_name("!isolate-endpoint", is_win, args.win_exe_suffix)
            uniso_cmd = resolve_command_name("!unisolate-endpoint", is_win, args.win_exe_suffix)
            c1, b1 = dispatch_ar(api_url, token, aid, iso_cmd, ["temp-isolate", aid])
            print(f"  [isolate-endpoint] {iso_cmd} -> HTTP {c1} | {json.dumps(b1, ensure_ascii=False)}")
            if c1 != 200 or b1.get("error"):
                any_error = True
            time.sleep(max(1, args.isolation_hold_seconds))
            c2, b2 = dispatch_ar(api_url, token, aid, uniso_cmd, ["release-network", aid])
            print(f"  [unisolate-endpoint] {uniso_cmd} -> HTTP {c2} | {json.dumps(b2, ensure_ascii=False)}")
            if c2 != 200 or b2.get("error"):
                any_error = True
            time.sleep(args.wait_seconds)

    return 1 if any_error else 0


if __name__ == "__main__":
    sys.exit(main())
