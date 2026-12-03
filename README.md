# Nexumi — SIEM-Based Threat Detection and Automated Response System

BCA Major Project (Semester V) — Wazuh-based detection engineering lab with MITRE ATT&CK mapping,
Python-driven response, and measured evaluation (default vs custom rules).

> **Safety:** all attack simulation is for systems you own, inside an isolated VMware host-only network.

## Architecture
```
Windows 11 (Wazuh agent + Sysmon) ─┐
Linux endpoint (Wazuh agent)      ─┼─► Wazuh server (Ubuntu) ─► decoders + rules ─► alert
Kali (attacker, isolated)  ───────┘                                   │
                                                  dashboard / Telegram+email / active response (IP block)
```

## Repository layout
| Path | Purpose |
|---|---|
| `wazuh/rules/nexumi_rules.xml` | 9 custom rules, mapped to T1110, T1059.001, T1136.001, T1053.005, T1046, T1486 |
| `wazuh/config/` | `ossec.conf` snippets for manager, Windows agent, Linux agent |
| `response/nexumi_block.py` | Active response: temporary iptables block, allow-list, dry-run, logging |
| `response/custom-nexumi*` | Telegram / SMTP notification integration |
| `eval/evaluate.py` | Computes detection rate, false positives, time-to-detect, ATT&CK coverage |
| `docs/SETUP.md` | Step-by-step lab build |
| `docs/TEST_PLAN.md` | Attack scenarios, benign baselines, evaluation procedure |

## Status
Code is written and the Python scripts are syntax/self-tested. **The rules have not yet been run against
a live Wazuh instance** — validate each with `wazuh-logtest` (see SETUP.md) and tune. Evaluation results
must come from your own recorded test runs; none are included.
