#!/usr/bin/env bash
set -euo pipefail

WAZUH_INSTALL_PATH="${WAZUH_INSTALL_PATH:-/var/ossec}"
S6_SERVICES_DIR="${S6_SERVICES_DIR:-/etc/services.d}"
ARCHIVE_RETENTION_DAYS="${ARCHIVE_RETENTION_DAYS:-14}"
OSSEC_CONF="${WAZUH_INSTALL_PATH}/etc/ossec.conf"

if [ -x "${WAZUH_INSTALL_PATH}/framework/python/bin/python3" ]; then
  PYTHON_BIN="${WAZUH_INSTALL_PATH}/framework/python/bin/python3"
else
  PYTHON_BIN="$(command -v python3)"
fi

normalize_permissions() {
  local is_root=0
  if [ "$(id -u)" -eq 0 ]; then
    is_root=1
  fi

  if [ -f "${OSSEC_CONF}" ]; then
    [ "${is_root}" -eq 1 ] && chown root:wazuh "${OSSEC_CONF}"
    chmod 640 "${OSSEC_CONF}"
  fi

  local decoder_file="${WAZUH_INSTALL_PATH}/etc/decoders/local_decoder.xml"
  if [ -f "${decoder_file}" ]; then
    [ "${is_root}" -eq 1 ] && chown root:wazuh "${decoder_file}"
    chmod 660 "${decoder_file}"
  fi

  local rules_file="${WAZUH_INSTALL_PATH}/etc/rules/local_rules.xml"
  if [ -f "${rules_file}" ]; then
    [ "${is_root}" -eq 1 ] && chown root:wazuh "${rules_file}"
    chmod 660 "${rules_file}"
  fi
}

clear_dir_contents() {
  local target_dir="$1"
  if [ -d "${target_dir}" ]; then
    find "${target_dir}" -mindepth 1 -delete
  fi
}

read_ossec_flags() {
  if [ ! -f "${OSSEC_CONF}" ]; then
    echo "vd=no indexer=no"
    return 0
  fi

  "${PYTHON_BIN}" - "${OSSEC_CONF}" <<'PY'
import sys
import xml.etree.ElementTree as ET

conf_path = sys.argv[1]
with open(conf_path, "r", encoding="utf-8") as fh:
    raw = fh.read()

root = ET.fromstring(f"<root>\n{raw}\n</root>")

def get_last_flag(section: str, key: str, default: str = "no") -> str:
    val = default
    for block in root.findall(f".//{section}"):
        el = block.find(key)
        if el is not None and el.text is not None:
            text = el.text.strip().lower()
            if text:
                val = text
    return val

vd = get_last_flag("vulnerability-detection", "enabled", "no")
indexer = get_last_flag("indexer", "enabled", "no")
print(f"vd={vd} indexer={indexer}")
PY
}

normalize_permissions

flags="$(read_ossec_flags)"
vd_enabled="no"
indexer_enabled="no"
for token in ${flags}; do
  case "${token}" in
    vd=*) vd_enabled="${token#vd=}" ;;
    indexer=*) indexer_enabled="${token#indexer=}" ;;
  esac
done

echo "[headless-cleanup] ossec.conf flags: vulnerability-detection=${vd_enabled}, indexer=${indexer_enabled}"

if [ "${vd_enabled}" = "no" ] || [ "${vd_enabled}" = "false" ] || [ "${vd_enabled}" = "0" ]; then
  for dir in \
    "${WAZUH_INSTALL_PATH}/queue/vd/feed" \
    "${WAZUH_INSTALL_PATH}/queue/vd/delayed" \
    "${WAZUH_INSTALL_PATH}/queue/vd/event" \
    "${WAZUH_INSTALL_PATH}/queue/vd/inventory" \
    "${WAZUH_INSTALL_PATH}/queue/vd/reports" \
    "${WAZUH_INSTALL_PATH}/queue/vd_updater/tmp" \
    "${WAZUH_INSTALL_PATH}/queue/vd_updater/rocksdb"; do
    clear_dir_contents "${dir}"
  done
  rm -f "${WAZUH_INSTALL_PATH}/queue/sockets/updater-ondemand"
  echo "[headless-cleanup] Cleared vulnerability-detection queues and updater cache."
fi

if [ "${indexer_enabled}" = "no" ] || [ "${indexer_enabled}" = "false" ] || [ "${indexer_enabled}" = "0" ]; then
  clear_dir_contents "${WAZUH_INSTALL_PATH}/queue/indexer"
  if [ -d "${S6_SERVICES_DIR}/filebeat" ]; then
    touch "${S6_SERVICES_DIR}/filebeat/down"
    echo "[headless-cleanup] Disabled Filebeat service (${S6_SERVICES_DIR}/filebeat/down)."
  fi
else
  rm -f "${S6_SERVICES_DIR}/filebeat/down"
fi

archives_dir="${WAZUH_INSTALL_PATH}/logs/archives"
if [ -d "${archives_dir}" ] && [[ "${ARCHIVE_RETENTION_DAYS}" =~ ^[0-9]+$ ]]; then
  pruned_count=$(find "${archives_dir}" -mindepth 2 -type f -mtime "+${ARCHIVE_RETENTION_DAYS}" -print -delete | wc -l)
  find "${archives_dir}" -mindepth 1 -type d -empty -delete 2>/dev/null || true
  echo "[headless-cleanup] Pruned ${pruned_count} rotated archive files older than ${ARCHIVE_RETENTION_DAYS} days."
fi

run_dir="${WAZUH_INSTALL_PATH}/var/run"
if [ -d "${run_dir}" ]; then
  stale_pids=$(find "${run_dir}" -maxdepth 1 -type f -name '*.pid' -print -delete | wc -l)
  echo "[headless-cleanup] Removed ${stale_pids} stale PID files from ${run_dir}."
fi
