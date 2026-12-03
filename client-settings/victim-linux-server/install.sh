#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AR_SRC_DIR="${SCRIPT_DIR}/active-response"
WAZUH_AR_BIN="/var/ossec/active-response/bin"
WAZUH_QUARANTINE_DIR="/var/ossec/quarantine"

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: Please run as root (e.g. sudo ./install.sh)" >&2
  exit 1
fi

install -d -m 0750 -o root -g wazuh "${WAZUH_AR_BIN}"
install -d -m 0700 -o root -g root "${WAZUH_QUARANTINE_DIR}"

for script_name in quarantine-file restore-file kill-process isolate-endpoint unisolate-endpoint; do
  src="${AR_SRC_DIR}/${script_name}"
  if [ ! -f "${src}" ]; then
    echo "ERROR: Missing script ${src}" >&2
    exit 1
  fi
  install -m 0750 -o root -g wazuh "${src}" "${WAZUH_AR_BIN}/${script_name}"
  echo "Installed ${WAZUH_AR_BIN}/${script_name}"
done

ls -la "${WAZUH_AR_BIN}" | grep -E "quarantine-file|restore-file|kill-process|isolate-endpoint|unisolate-endpoint"
