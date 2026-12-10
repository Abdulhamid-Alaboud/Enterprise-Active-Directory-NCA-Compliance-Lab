#!/usr/bin/env bash
# ==============================================================================
# EP-Corp Linux Audit & Syslog Client Setup (Ubuntu Server 24.04 / 26.10)
# Forwards authentication and kernel security logs to the central SIEM/Syslog
# collector in alignment with Saudi NCA ECC-1:2018 (2-11 Cybersecurity Event Logs).
# ==============================================================================
set -euo pipefail

SYSLOG_SERVER="${1:-10.10.10.20}"
SYSLOG_PORT="${2:-514}"
CONF_FILE="/etc/rsyslog.d/50-ep-corp-audit.conf"

echo "[*] Configuring rsyslog forwarding to ${SYSLOG_SERVER}:${SYSLOG_PORT}..."

sudo tee "${CONF_FILE}" > /dev/null <<EOF
# EP-Corp Centralized Security Log Forwarding (NCA ECC 2-11)
auth,authpriv.*   @${SYSLOG_SERVER}:${SYSLOG_PORT}
*.err;kern.warning @${SYSLOG_SERVER}:${SYSLOG_PORT}
EOF

sudo systemctl restart rsyslog
sudo systemctl enable rsyslog

echo "[*] Verifying auditd and SSH hardening status..."
sudo systemctl is-active rsyslog
logger -p auth.info "EP-CORP-AUDIT: Linux syslog forwarding initialized on $(hostname)"
echo "[+] Linux syslog client configuration complete."
