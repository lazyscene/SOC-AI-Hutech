import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest


PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
AR_BIN_DIR = os.path.join(PROJECT_ROOT, "configs", "wazuh", "active-response")


def _run_ar_script(script_name: str, payload: dict, env_overrides: dict) -> subprocess.CompletedProcess:
    script_path = os.path.join(AR_BIN_DIR, script_name)
    env = os.environ.copy()
    env.update(env_overrides)
    return subprocess.run(
        [sys.executable, script_path],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        env=env,
        timeout=10,
    )


class TestWazuhActiveResponseScripts(unittest.TestCase):
    def test_scripts_exist_and_are_executable(self):
        for name in ("quarantine-file", "restore-file", "kill-process", "isolate-endpoint", "unisolate-endpoint"):
            path = os.path.join(AR_BIN_DIR, name)
            self.assertTrue(os.path.isfile(path), f"Missing AR script: {path}")
            self.assertTrue(os.access(path, os.X_OK), f"AR script not executable: {path}")

    def test_restore_file_restores_quarantined_file_mode_and_refuses_unsafe_targets(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ar_log = os.path.join(tmpdir, "active-responses.log")
            q_dir = os.path.join(tmpdir, "quarantine")
            target = os.path.join(tmpdir, "false_positive_tool.sh")
            payload_bytes = b"#!/bin/sh\necho harmless-admin-tool\n"
            with open(target, "wb") as fh:
                fh.write(payload_bytes)
            os.chmod(target, 0o640)

            env = {"WAZUH_AR_LOG": ar_log, "WAZUH_QUARANTINE_DIR": q_dir}
            res_q = _run_ar_script(
                "quarantine-file",
                {"version": 1, "command": "add", "parameters": {"extra_args": ["quarantine", target]}},
                env,
            )
            self.assertEqual(res_q.returncode, 0, res_q.stderr)
            self.assertFalse(os.path.exists(target))

            res_r = _run_ar_script(
                "restore-file",
                {"version": 1, "command": "add", "parameters": {"extra_args": ["restore", target]}},
                env,
            )
            self.assertEqual(res_r.returncode, 0, res_r.stderr)
            self.assertTrue(os.path.isfile(target))
            with open(target, "rb") as fh:
                self.assertEqual(fh.read(), payload_bytes)
            self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o640)
            self.assertEqual(os.listdir(q_dir), [])

            # Re-quarantine then refuse overwrite if destination already recreated
            res_q2 = _run_ar_script(
                "quarantine-file",
                {"version": 1, "command": "add", "parameters": {"extra_args": ["quarantine", target]}},
                env,
            )
            self.assertEqual(res_q2.returncode, 0)
            with open(target, "wb") as fh:
                fh.write(b"new-file-at-dest")
            res_conflict = _run_ar_script(
                "restore-file",
                {"version": 1, "command": "add", "parameters": {"extra_args": ["restore", target]}},
                env,
            )
            self.assertEqual(res_conflict.returncode, 0)
            with open(target, "rb") as fh:
                self.assertEqual(fh.read(), b"new-file-at-dest")

            # Refuse protected OS path
            res_prot = _run_ar_script(
                "restore-file",
                {"version": 1, "command": "add", "parameters": {"extra_args": ["restore", "/etc/passwd"]}},
                env,
            )
            self.assertEqual(res_prot.returncode, 0)

            with open(ar_log, "r", encoding="utf-8") as fh:
                log_text = fh.read()
            self.assertIn("RESTORED", log_text)
            self.assertIn("WARNING destination already exists", log_text)
            self.assertIn("REFUSED protected path: /etc/passwd", log_text)

    def test_client_settings_structure_and_sync(self):
        client_root = os.path.join(PROJECT_ROOT, "client-settings")
        shared_script = os.path.join(client_root, "test_active_response.py")
        self.assertTrue(os.path.isfile(shared_script))
        self.assertTrue(os.path.isfile(os.path.join(client_root, "README.md")))

        lin_dir = os.path.join(client_root, "victim-linux-server")
        self.assertTrue(os.path.isfile(os.path.join(lin_dir, "ossec.conf")))
        self.assertTrue(os.path.isfile(os.path.join(lin_dir, "install.sh")))
        for name in ("quarantine-file", "restore-file", "kill-process", "isolate-endpoint", "unisolate-endpoint"):
            with open(os.path.join(AR_BIN_DIR, name), "rb") as a, open(os.path.join(lin_dir, "active-response", name), "rb") as b:
                self.assertEqual(a.read(), b.read(), f"Out-of-sync Linux script in client-settings: {name}")

        win_dir = os.path.join(client_root, "victim-windows-10")
        self.assertTrue(os.path.isfile(os.path.join(win_dir, "ossec.conf")))
        self.assertTrue(os.path.isfile(os.path.join(win_dir, "build-and-install.ps1")))
        for name in ("quarantine-file.cs", "restore-file.cs", "kill-process.cs", "isolate-endpoint.cs", "unisolate-endpoint.cs"):
            self.assertTrue(os.path.isfile(os.path.join(win_dir, "active-response", name)), f"Missing Windows AR C# source: {name}")

    def test_quarantine_file_moves_locks_and_refuses_protected_paths(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ar_log = os.path.join(tmpdir, "active-responses.log")
            q_dir = os.path.join(tmpdir, "quarantine")
            target = os.path.join(tmpdir, "malware_sample.bin")
            with open(target, "wb") as fh:
                fh.write(b"evil-payload-content")

            env = {"WAZUH_AR_LOG": ar_log, "WAZUH_QUARANTINE_DIR": q_dir}
            res = _run_ar_script(
                "quarantine-file",
                {"version": 1, "command": "add", "parameters": {"extra_args": ["quarantine", target]}},
                env,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(os.path.exists(target))

            entries = os.listdir(q_dir)
            q_files = [e for e in entries if e.endswith(".quarantined")]
            meta_files = [e for e in entries if e.endswith(".meta.json")]
            self.assertEqual(len(q_files), 1)
            self.assertEqual(len(meta_files), 1)

            q_path = os.path.join(q_dir, q_files[0])
            self.assertEqual(stat.S_IMODE(os.stat(q_path).st_mode), 0o000)

            with open(os.path.join(q_dir, meta_files[0]), "r", encoding="utf-8") as fh:
                meta = json.load(fh)
            self.assertEqual(meta["original_path"], target)
            self.assertEqual(len(meta["sha256"]), 64)

            res_refuse = _run_ar_script(
                "quarantine-file",
                {"version": 1, "command": "add", "parameters": {"extra_args": ["quarantine", "/bin/bash"]}},
                env,
            )
            self.assertEqual(res_refuse.returncode, 0, res_refuse.stderr)

            with open(ar_log, "r", encoding="utf-8") as fh:
                log_text = fh.read()
            self.assertIn("QUARANTINED", log_text)
            self.assertIn("REFUSED protected path: /bin/bash", log_text)

    def test_kill_process_terminates_child_and_refuses_protected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ar_log = os.path.join(tmpdir, "active-responses.log")
            env = {"WAZUH_AR_LOG": ar_log}

            proc = subprocess.Popen(["sleep", "60"])
            try:
                res = _run_ar_script(
                    "kill-process",
                    {"version": 1, "command": "add", "parameters": {"extra_args": ["kill", str(proc.pid)]}},
                    env,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                rc = proc.wait(timeout=5)
                self.assertNotEqual(rc, 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()

            res_pid1 = _run_ar_script(
                "kill-process",
                {"version": 1, "command": "add", "parameters": {"extra_args": ["kill", "1"]}},
                env,
            )
            self.assertEqual(res_pid1.returncode, 0)

            res_sshd = _run_ar_script(
                "kill-process",
                {"version": 1, "command": "add", "parameters": {"extra_args": ["kill", "sshd"]}},
                env,
            )
            self.assertEqual(res_sshd.returncode, 0)

            with open(ar_log, "r", encoding="utf-8") as fh:
                log_text = fh.read()
            self.assertIn(f"TARGET_PID={proc.pid}", log_text)
            self.assertIn("REFUSED protected/ancestor PID 1", log_text)
            self.assertIn("REFUSED protected process name 'sshd'", log_text)

    def test_isolate_and_unisolate_endpoint_with_mock_iptables(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ar_log = os.path.join(tmpdir, "active-responses.log")
            ipt_log = os.path.join(tmpdir, "iptables_calls.log")
            ossec_conf = os.path.join(tmpdir, "ossec.conf")
            mock_ipt = os.path.join(tmpdir, "mock_iptables.sh")

            with open(ossec_conf, "w", encoding="utf-8") as fh:
                fh.write(
                    "<ossec_config>\n"
                    "  <client><server><address>192.168.171.34</address></server></client>\n"
                    "</ossec_config>\n"
                )

            with open(mock_ipt, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/usr/bin/env bash\n"
                    f"echo \"$*\" >> \"{ipt_log}\"\n"
                    "if [ \"$1\" = \"-C\" ]; then\n"
                    "  exit 1\n"
                    "fi\n"
                    "if [ \"$1\" = \"-D\" ]; then\n"
                    "  count_file=\"" + tmpdir + "/del_count_${2}\"\n"
                    "  if [ -f \"$count_file\" ]; then exit 1; fi\n"
                    "  touch \"$count_file\"\n"
                    "  exit 0\n"
                    "fi\n"
                    "exit 0\n"
                )
            os.chmod(mock_ipt, 0o755)

            env = {
                "WAZUH_AR_LOG": ar_log,
                "WAZUH_OSSEC_CONF": ossec_conf,
                "WAZUH_IPTABLES_BIN": mock_ipt,
            }

            res_iso = _run_ar_script(
                "isolate-endpoint",
                {"version": 1, "command": "add", "parameters": {"extra_args": ["temp-isolate", "192.168.214.10"]}},
                env,
            )
            self.assertEqual(res_iso.returncode, 0, res_iso.stderr)

            res_uniso = _run_ar_script(
                "unisolate-endpoint",
                {"version": 1, "command": "add", "parameters": {"extra_args": ["release-network", "002"]}},
                env,
            )
            self.assertEqual(res_uniso.returncode, 0, res_uniso.stderr)

            with open(ipt_log, "r", encoding="utf-8") as fh:
                calls = fh.read()
            self.assertIn("-N WAZUH_ISO_IN", calls)
            self.assertIn("-N WAZUH_ISO_OUT", calls)
            self.assertIn("-A WAZUH_ISO_IN -s 192.168.171.34 -p tcp --sport 1514", calls)
            self.assertIn("-A WAZUH_ISO_IN -s 192.168.171.34 -p tcp --dport 22 -j RETURN", calls)
            self.assertIn("-A WAZUH_ISO_OUT -d 192.168.171.34 -p tcp --dport 1514 -j RETURN", calls)
            self.assertIn("-I INPUT 1 -j WAZUH_ISO_IN", calls)
            self.assertIn("-I OUTPUT 1 -j WAZUH_ISO_OUT", calls)
            self.assertIn("-D INPUT -j WAZUH_ISO_IN", calls)
            self.assertIn("-D OUTPUT -j WAZUH_ISO_OUT", calls)
            self.assertIn("-X WAZUH_ISO_IN", calls)
            self.assertIn("-X WAZUH_ISO_OUT", calls)

            with open(ar_log, "r", encoding="utf-8") as fh:
                ar_text = fh.read()
            self.assertIn("ISOLATED endpoint (mode=temp-isolate, manager_ip=192.168.171.34)", ar_text)
            self.assertIn("UNISOLATED endpoint (mode=release-network)", ar_text)

    def test_windows_quarantine_source_includes_lock_recovery_and_protected_processes(self):
        q_cs = os.path.join(
            PROJECT_ROOT,
            "client-settings",
            "victim-windows-10",
            "active-response",
            "quarantine-file.cs",
        )
        with open(q_cs, "r", encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn("ProtectedProcessNames", src)
        self.assertIn("TerminateLockingProcessesForPath", src)
        self.assertIn("MoveFileWithLockRecovery", src)
        self.assertIn("catch (IOException", src)
        self.assertIn("catch (UnauthorizedAccessException", src)
        self.assertIn("FileAttributes.ReadOnly", src)
        self.assertIn("!File.Exists(resolvedTarget)", src)
        self.assertIn("FileShare.ReadWrite", src)
        move_idx = src.index("MoveFileWithLockRecovery(")
        self.assertLess(
            src.index("TerminateLockingProcessesForPath(resolvedTarget)", move_idx),
            src.index("File.Move(resolvedTarget, dest)", move_idx),
        )

    def test_windows_isolation_sources_capture_and_restore_profiles(self):
        iso_cs = os.path.join(
            PROJECT_ROOT,
            "client-settings",
            "victim-windows-10",
            "active-response",
            "isolate-endpoint.cs",
        )
        uniso_cs = os.path.join(
            PROJECT_ROOT,
            "client-settings",
            "victim-windows-10",
            "active-response",
            "unisolate-endpoint.cs",
        )
        with open(iso_cs, "r", encoding="utf-8") as fh:
            iso_src = fh.read()
        with open(uniso_cs, "r", encoding="utf-8") as fh:
            uniso_src = fh.read()

        self.assertIn("CaptureFirewallProfiles", iso_src)
        self.assertIn("advfirewall show allprofiles", iso_src)
        self.assertIn("advfirewall set allprofiles state on", iso_src)
        for profile in ("domainprofile", "privateprofile", "publicprofile"):
            self.assertIn(profile, iso_src)
            self.assertIn(profile, uniso_src)
        self.assertIn("ValidPolicyRegex", uniso_src)
        self.assertIn("firewallpolicy", uniso_src)

        # Verify zero-gap firewall ordering in unisolate-endpoint.cs: restore policy BEFORE deleting allow rules
        uniso_policy_idx = uniso_src.index("advfirewall set allprofiles firewallpolicy")
        uniso_per_prof_idx = uniso_src.index("advfirewall set {0} firewallpolicy")
        uniso_del_idx = uniso_src.index('advfirewall firewall delete rule name=')
        self.assertLess(uniso_per_prof_idx, uniso_del_idx)
        self.assertLess(uniso_policy_idx, uniso_del_idx)

        # Verify zero-gap firewall ordering in isolate-endpoint.cs:
        # 1) RestoreFirewallFromState restores policy BEFORE deleting allow rules
        restore_start = iso_src.index("RestoreFirewallFromState(")
        restore_end = iso_src.index("ExtractMode(", restore_start)
        restore_fn = iso_src[restore_start:restore_end]
        self.assertLess(
            restore_fn.index("advfirewall set allprofiles firewallpolicy"),
            restore_fn.index("advfirewall firewall delete rule name="),
        )
        # 2) Main updates allow rules in place via EnsureAllowRule without deleting before add
        self.assertIn("EnsureAllowRule", iso_src)
        self.assertIn('advfirewall firewall show rule name=', iso_src)
        self.assertIn('advfirewall firewall set rule name=', iso_src)
        main_src = iso_src[iso_src.index("public static int Main("):]
        self.assertIn("EnsureAllowRule(", main_src)
        self.assertNotIn("advfirewall firewall delete rule name=", main_src)


if __name__ == "__main__":
    unittest.main()
