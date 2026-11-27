#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
    echo "Запустите установщик от root" >&2
    exit 1
fi

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
install -m 0755 "$HERE/freeipa_trust_monitor.py" /usr/local/libexec/freeipa_trust_monitor.py
install -m 0644 "$HERE/freeipa-trust-monitor.service" /etc/systemd/system/freeipa-trust-monitor.service
install -m 0644 "$HERE/freeipa-trust-monitor.timer" /etc/systemd/system/freeipa-trust-monitor.timer
systemctl daemon-reload
systemctl enable --now freeipa-trust-monitor.timer
systemctl start freeipa-trust-monitor.service
systemctl --no-pager --full status freeipa-trust-monitor.timer
