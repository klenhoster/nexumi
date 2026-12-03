#!/usr/bin/env python3
"""
Nexumi active response: temporarily block an attacker IP on a Linux endpoint.

Wazuh calls this script with a JSON message on stdin:
  command "add"    -> block the source IP
  command "delete" -> unblock (sent automatically after <timeout>)

Safeguards: allow-list, IP validation, dry-run mode, action logging.
Install on the Linux agent: /var/ossec/active-response/bin/nexumi_block.py (root:wazuh, 750)
"""
import ipaddress
import json
import os
import subprocess
import sys
from datetime import datetime, timezone

LOG_FILE = "/var/ossec/logs/nexumi-response.log"
ALLOWLIST_FILE = "/var/ossec/etc/nexumi_allowlist.txt"
DRY_RUN = os.environ.get("NEXUMI_DRY_RUN", "0") == "1"


def log(msg):
    line = f"{datetime.now(timezone.utc).isoformat()} nexumi-block: {msg}\n"
    try:
        with open(LOG_FILE, "a") as f:
            f.write(line)
    except OSError:
        sys.stderr.write(line)


def load_allowlist():
    nets = []
    try:
        with open(ALLOWLIST_FILE) as f:
            for raw in f:
                raw = raw.split("#")[0].strip()
                if raw:
                    nets.append(ipaddress.ip_network(raw, strict=False))
    except FileNotFoundError:
        log("allow-list file missing; only loopback/unspecified are protected")
    return nets


def is_protected(ip, allow):
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        return True
    return any(addr in net for net in allow)


def run(cmd):
    if DRY_RUN:
        log(f"DRY-RUN {' '.join(cmd)}")
        return 0
    return subprocess.run(cmd, capture_output=True, text=True).returncode


def block(ip):
    rule = ["INPUT", "-s", ip, "-j", "DROP"]
    if run(["iptables", "-w", "-C"] + rule) == 0 and not DRY_RUN:
        log(f"{ip} already blocked")
        return
    rc = run(["iptables", "-w", "-I"] + rule)
    log(f"BLOCK {ip} rc={rc}")


def unblock(ip):
    rc = run(["iptables", "-w", "-D", "INPUT", "-s", ip, "-j", "DROP"])
    log(f"UNBLOCK {ip} rc={rc}")


def main():
    try:
        msg = json.loads(sys.stdin.readline())
        command = msg["command"]
        alert = msg["parameters"]["alert"]
        ip = alert.get("data", {}).get("srcip", "")
        ipaddress.ip_address(ip)  # validates; raises ValueError if bad
    except (ValueError, KeyError, json.JSONDecodeError) as exc:
        log(f"invalid input, no action taken: {exc}")
        return 1

    rule = alert.get("rule", {})
    if command == "add":
        if is_protected(ip, load_allowlist()):
            log(f"SKIP {ip} is allow-listed/protected (rule {rule.get('id')})")
            return 0
        log(f"trigger rule={rule.get('id')} desc={rule.get('description')}")
        block(ip)
    elif command == "delete":
        unblock(ip)
    else:
        log(f"unknown command {command!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
