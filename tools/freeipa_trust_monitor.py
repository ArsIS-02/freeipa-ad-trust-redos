#!/usr/bin/env python3
"""Проверка Winbind и доверия FreeIPA ↔ AD с heartbeat в локальный syslog.

Запуск от root: python3 freeipa_trust_monitor.py --json
Только локальная проверка без syslog: добавить --no-syslog.
Синтетический аварийный сигнал для проверки Graylog: --self-test.
"""
from __future__ import annotations

import argparse
import json
import shlex
import subprocess
from datetime import datetime, timezone
from typing import Iterable

TAG = "freeipa_trust_monitor"
SERVICES = ("smb", "winbind")
KNOWN_SIGNATURES = {
    "WITHIN_FOREST": ("Ignoring WITHIN_FOREST trust", "Can't find winbindd domain"),
    "FOREST_TRUST_INFO": ("dsdb_trust_forest_info_to_lsa", "NT_STATUS_INVALID_PARAMETER"),
}


def run_command(command: list[str], timeout: int = 15) -> subprocess.CompletedProcess:
    """Выполнить read-only команду и превратить timeout в обычный результат."""
    try:
        return subprocess.run(command, text=True, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        return subprocess.CompletedProcess(command, 124, exc.stdout or "", exc.stderr or "timeout")
    except OSError as exc:
        return subprocess.CompletedProcess(command, 127, "", str(exc))


def parse_online_domains(output: str) -> dict[str, str]:
    domains = {}
    for line in output.splitlines():
        if ":" not in line:
            continue
        name, status = line.split(":", 1)
        name, status = name.strip(), status.strip()
        if name and status:
            domains[name] = status
    return domains


def compact(items: Iterable[str]) -> str:
    values = [str(item).strip() for item in items if str(item).strip()]
    return ",".join(values) if values else "none"


def collect(runner=run_command, journal_minutes: int = 6) -> dict:
    services = {}
    failures = []
    for service in SERVICES:
        result = runner(["systemctl", "is-active", service])
        state = (result.stdout or result.stderr).strip() or "unknown"
        services[service] = state
        if result.returncode != 0 or state != "active":
            failures.append(f"{service}={state}")

    secret = runner(["wbinfo", "-t"])
    if secret.returncode != 0:
        failures.append("trust_secret=failed")

    own_result = runner(["wbinfo", "--own-domain"])
    own_domain = own_result.stdout.strip() if own_result.returncode == 0 else ""
    online = runner(["wbinfo", "--online-status"])
    domains = parse_online_domains(online.stdout) if online.returncode == 0 else {}
    if online.returncode != 0:
        failures.append("online_status=failed")
    trusted = sorted(name for name in domains if name != "BUILTIN" and name != own_domain)
    if online.returncode == 0 and not trusted:
        failures.append("trusted_domains=none")
    for domain in trusted:
        if domains[domain].lower() != "active connection":
            failures.append(f"domain_{domain}={domains[domain].replace(' ', '_')}")

    journal = runner([
        "journalctl", "-u", "smb", "-u", "winbind",
        "--since", f"{journal_minutes} minutes ago", "--no-pager", "-o", "cat",
    ], timeout=20)
    if journal.returncode != 0:
        failures.append("journal=unavailable")
    journal_text = journal.stdout or ""
    signatures = []
    if any(text in journal_text for text in KNOWN_SIGNATURES["WITHIN_FOREST"]):
        signatures.append("WITHIN_FOREST")
    if all(text in journal_text for text in KNOWN_SIGNATURES["FOREST_TRUST_INFO"]):
        signatures.append("FOREST_TRUST_INFO")

    current_ok = not failures
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": "freeipa_trust_health",
        "trust_status": "OK" if current_ok and not signatures else "ERROR",
        "current_status": "OK" if current_ok else "ERROR",
        "test": False,
        "smb": services["smb"],
        "winbind": services["winbind"],
        "trust_secret": "ok" if secret.returncode == 0 else "failed",
        "own_domain": own_domain or "unknown",
        "trusted_domains": trusted,
        "online_domains": domains,
        "signatures": signatures,
        "failures": failures,
    }


def self_test() -> dict:
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": "freeipa_trust_health",
        "trust_status": "ERROR",
        "current_status": "OK",
        "test": True,
        "smb": "active",
        "winbind": "active",
        "trust_secret": "ok",
        "own_domain": "IPA",
        "trusted_domains": ["AD"],
        "online_domains": {"AD": "active connection"},
        "signatures": ["WITHIN_FOREST", "FOREST_TRUST_INFO"],
        "failures": ["synthetic_test"],
    }


def syslog_message(result: dict) -> str:
    fields = [
        "event=freeipa_trust_health",
        f"trust_status={result['trust_status']}",
        f"current_status={result['current_status']}",
        f"test={str(result['test']).lower()}",
        f"smb={result['smb']}",
        f"winbind={result['winbind']}",
        f"trust_secret={result['trust_secret']}",
        f"trusted_domains={compact(result['trusted_domains'])}",
        f"signatures={compact(result['signatures'])}",
        f"failures={compact(result['failures'])}",
    ]
    return " ".join(fields)


def send_syslog(result: dict) -> None:
    priority = "local4.err" if result["trust_status"] == "ERROR" else "local4.info"
    subprocess.run([
        "logger", "--tag", TAG, "--priority", priority, "--", syslog_message(result)
    ], check=True, timeout=10)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="вывести структурированный результат")
    parser.add_argument("--no-syslog", action="store_true", help="не отправлять результат в syslog")
    parser.add_argument("--self-test", action="store_true", help="отправить безопасный synthetic ERROR")
    args = parser.parse_args()

    result = self_test() if args.self_test else collect()
    if not args.no_syslog:
        send_syslog(result)
    print(json.dumps(result, ensure_ascii=False) if args.json else syslog_message(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
