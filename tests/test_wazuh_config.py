import os
import stat
import subprocess
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET


PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OSSEC_CONF_PATH = os.path.join(PROJECT_ROOT, "configs", "wazuh", "ossec.conf")
COMPOSE_PATH = os.path.join(PROJECT_ROOT, "docker-compose.yml")
CLEANUP_SCRIPT_PATH = os.path.join(PROJECT_ROOT, "configs", "wazuh", "entrypoint-cleanup.sh")


def _parse_ossec_conf(path: str) -> ET.Element:
    with open(path, "r", encoding="utf-8") as fh:
        raw = fh.read()
    return ET.fromstring(f"<root>\n{raw}\n</root>")


def _get_last_tag_text(root: ET.Element, section: str, key: str) -> str:
    val = ""
    for block in root.findall(f".//{section}"):
        el = block.find(key)
        if el is not None and el.text is not None:
            val = el.text.strip().lower()
    return val


class TestWazuhHeadlessConfig(unittest.TestCase):
    def test_ossec_conf_disables_vd_indexer_and_plain_logall_while_preserving_json_archives(self):
        root = _parse_ossec_conf(OSSEC_CONF_PATH)
        self.assertEqual(_get_last_tag_text(root, "vulnerability-detection", "enabled"), "no")
        self.assertEqual(_get_last_tag_text(root, "vulnerability-detection", "index-status"), "no")
        self.assertEqual(_get_last_tag_text(root, "indexer", "enabled"), "no")
        self.assertEqual(_get_last_tag_text(root, "global", "logall"), "no")
        self.assertEqual(_get_last_tag_text(root, "global", "logall_json"), "yes")
        self.assertEqual(_get_last_tag_text(root, "global", "jsonout_output"), "yes")
        self.assertEqual(_get_last_tag_text(root, "global", "alerts_log"), "yes")
        commands = {
            (cmd.findtext("name") or "").strip(): (cmd.findtext("executable") or "").strip()
            for cmd in root.findall(".//command")
        }
        for ar_name in ("quarantine-file", "restore-file", "kill-process", "isolate-endpoint", "unisolate-endpoint"):
            self.assertEqual(commands.get(ar_name), ar_name, f"Missing AR command in ossec.conf: {ar_name}")

    def test_docker_compose_mounts_config_via_wazuh_config_mount_and_persists_queue(self):
        with open(COMPOSE_PATH, "r", encoding="utf-8") as fh:
            compose_text = fh.read()

        self.assertIn("wazuh_queue:/var/ossec/queue", compose_text)
        self.assertIn("./configs/wazuh/ossec.conf:/wazuh-config-mount/etc/ossec.conf:ro", compose_text)
        self.assertIn(
            "./configs/wazuh/local_decoder.xml:/wazuh-config-mount/etc/decoders/local_decoder.xml:ro",
            compose_text,
        )
        self.assertIn(
            "./configs/wazuh/local_rules.xml:/wazuh-config-mount/etc/rules/local_rules.xml:ro",
            compose_text,
        )
        self.assertIn(
            "./configs/wazuh/entrypoint-cleanup.sh:/entrypoint-scripts/10-headless-cleanup.sh:ro",
            compose_text,
        )
        self.assertNotIn(":/var/ossec/etc/ossec.conf", compose_text)
        self.assertIn("\n  wazuh_queue:\n", compose_text + "\n")

    def test_entrypoint_cleanup_script_syntax_and_behavior(self):
        self.assertTrue(os.access(CLEANUP_SCRIPT_PATH, os.X_OK), "entrypoint-cleanup.sh must be executable")
        syntax = subprocess.run(["bash", "-n", CLEANUP_SCRIPT_PATH], capture_output=True, text=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

        with tempfile.TemporaryDirectory() as tmpdir:
            wazuh_dir = os.path.join(tmpdir, "ossec")
            s6_dir = os.path.join(tmpdir, "services.d")
            os.makedirs(os.path.join(wazuh_dir, "etc", "decoders"))
            os.makedirs(os.path.join(wazuh_dir, "etc", "rules"))
            os.makedirs(os.path.join(s6_dir, "filebeat"))

            # Populate stale VD/indexer files plus state_track file that should remain
            stale_paths = [
                os.path.join(wazuh_dir, "queue", "vd", "feed", "0001.sst"),
                os.path.join(wazuh_dir, "queue", "vd", "delayed", "0001.sst"),
                os.path.join(wazuh_dir, "queue", "vd", "event", "0001.sst"),
                os.path.join(wazuh_dir, "queue", "vd", "inventory", "0001.sst"),
                os.path.join(wazuh_dir, "queue", "vd", "reports", "0001.sst"),
                os.path.join(wazuh_dir, "queue", "vd_updater", "tmp", "vd_tmp.json"),
                os.path.join(wazuh_dir, "queue", "vd_updater", "rocksdb", "meta", "0001.sst"),
                os.path.join(wazuh_dir, "queue", "indexer", "db", "0001.sst"),
                os.path.join(wazuh_dir, "queue", "sockets", "updater-ondemand"),
            ]
            for p in stale_paths:
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write("stale")

            keep_path = os.path.join(wazuh_dir, "queue", "vd", "state_track", "CURRENT")
            os.makedirs(os.path.dirname(keep_path), exist_ok=True)
            with open(keep_path, "w", encoding="utf-8") as fh:
                fh.write("MANIFEST-000001\n")

            stale_pid = os.path.join(wazuh_dir, "var", "run", "wazuh-analysisd-456.pid")
            keep_state = os.path.join(wazuh_dir, "var", "run", "wazuh-analysisd.state")
            os.makedirs(os.path.dirname(stale_pid), exist_ok=True)
            with open(stale_pid, "w", encoding="utf-8") as fh:
                fh.write("456\n")
            with open(keep_state, "w", encoding="utf-8") as fh:
                fh.write("state=ok\n")

            active_archive = os.path.join(wazuh_dir, "logs", "archives", "archives.json")
            old_rotated_archive = os.path.join(wazuh_dir, "logs", "archives", "2026", "Oct", "ossec-archive-01.json.gz")
            recent_rotated_archive = os.path.join(wazuh_dir, "logs", "archives", "2026", "Nov", "ossec-archive-22.json.gz")
            for p in (active_archive, old_rotated_archive, recent_rotated_archive):
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write("{}\n")

            old_mtime = time.time() - (20 * 86400)
            os.utime(active_archive, (old_mtime, old_mtime))
            os.utime(old_rotated_archive, (old_mtime, old_mtime))

            conf_dest = os.path.join(wazuh_dir, "etc", "ossec.conf")
            with open(OSSEC_CONF_PATH, "r", encoding="utf-8") as src, open(conf_dest, "w", encoding="utf-8") as dst:
                dst.write(src.read())
            os.chmod(conf_dest, 0o775)

            env = os.environ.copy()
            env["WAZUH_INSTALL_PATH"] = wazuh_dir
            env["S6_SERVICES_DIR"] = s6_dir
            env["ARCHIVE_RETENTION_DAYS"] = "14"

            res = subprocess.run(["bash", CLEANUP_SCRIPT_PATH], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

            for p in stale_paths:
                self.assertFalse(os.path.exists(p), f"Expected stale path to be removed: {p}")
            self.assertTrue(os.path.exists(keep_path), "state_track metadata should remain")
            self.assertFalse(os.path.exists(stale_pid), "stale PID file should be removed")
            self.assertTrue(os.path.exists(keep_state), "daemon state file should remain")
            self.assertFalse(os.path.exists(old_rotated_archive), "rotated archive >14d should be pruned")
            self.assertTrue(os.path.exists(recent_rotated_archive), "recent rotated archive should remain")
            self.assertTrue(os.path.exists(active_archive), "active archives.json must never be deleted")
            self.assertTrue(os.path.exists(os.path.join(s6_dir, "filebeat", "down")))
            self.assertEqual(stat.S_IMODE(os.stat(conf_dest).st_mode), 0o640)

            # Verify re-enabling indexer removes the filebeat down marker and keeps indexer queue
            with open(conf_dest, "w", encoding="utf-8") as fh:
                fh.write(
                    "<ossec_config>\n"
                    "  <vulnerability-detection><enabled>no</enabled></vulnerability-detection>\n"
                    "  <indexer><enabled>yes</enabled></indexer>\n"
                    "</ossec_config>\n"
                )
            indexer_keep = os.path.join(wazuh_dir, "queue", "indexer", "db", "keep.sst")
            os.makedirs(os.path.dirname(indexer_keep), exist_ok=True)
            with open(indexer_keep, "w", encoding="utf-8") as fh:
                fh.write("ok")

            res2 = subprocess.run(["bash", CLEANUP_SCRIPT_PATH], env=env, capture_output=True, text=True)
            self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
            self.assertFalse(os.path.exists(os.path.join(s6_dir, "filebeat", "down")))
            self.assertTrue(os.path.exists(indexer_keep))

    def test_local_rules_xml_suppresses_wazuh_ar_loop_and_windows_update_noise(self):
        local_rules_path = os.path.join(PROJECT_ROOT, "configs", "wazuh", "local_rules.xml")
        root = _parse_ossec_conf(local_rules_path)
        rules = {r.attrib.get("id"): r for r in root.findall(".//rule")}
        self.assertIn("100301", rules)
        self.assertIn("100302", rules)

        r_ar = rules["100301"]
        self.assertEqual(r_ar.attrib.get("level"), "0")
        self.assertEqual((r_ar.findtext("if_group") or "").strip(), "sysmon_eid1_detections")
        ar_fields = {f.attrib.get("name"): (f.text or "") for f in r_ar.findall("field")}
        self.assertIn("isolate-endpoint", ar_fields.get("win.eventdata.parentImage", ""))
        self.assertIn("NT AUTHORITY", ar_fields.get("win.eventdata.parentUser", ""))

        r_wu = rules["100302"]
        self.assertEqual(r_wu.attrib.get("level"), "0")
        self.assertEqual((r_wu.findtext("if_sid") or "").strip(), "92217, 92219")
        wu_fields = {f.attrib.get("name"): (f.text or "") for f in r_wu.findall("field")}
        self.assertIn("SoftwareDistribution", wu_fields.get("win.eventdata.targetFilename", ""))
        self.assertIn("svchost", wu_fields.get("win.eventdata.image", ""))


if __name__ == "__main__":
    unittest.main()
