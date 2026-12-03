# Test plan and evaluation (Weeks 10–11)

Run every scenario **10 times** with the default ruleset and **10 times** with custom rules. Record each run in
`eval/test_runs.csv` (UTC start time). Also run **benign** baselines (`is_attack=0`) the same number of times.
Only test systems in your isolated lab.

| Scenario key | Technique | How to trigger (from Kali or on the endpoint) | Benign baseline |
|---|---|---|---|
| `ssh_bruteforce` | T1110 | `hydra -l labuser -P small_wordlist.txt ssh://<linux-ip> -t 4` | one mistyped password |
| `rdp_bruteforce` | T1110 | `hydra -l labuser -P small_wordlist.txt rdp://<win-ip> -t 1` | one mistyped password |
| `powershell` | T1059.001 | `powershell -nop -w hidden -enc <base64 of "Write-Output nexumi-test">` | admin running `Get-Process` |
| `create_account` | T1136.001 | Win: `net user nexumitest P@ssw0rd! /add` · Linux: `sudo useradd nexumitest` (delete afterwards) | admin creating a planned user |
| `scheduled_task` | T1053.005 | `schtasks /create /tn NexumiTest /tr notepad.exe /sc daily /st 23:00` (delete afterwards) | Windows Update tasks |
| `network_scan` | T1046 | `nmap -sS -p 1-1000 <target-ip>` (Suricata needed for 100140) | normal browsing/updates |
| `mass_file_change` | T1486 | Safe: append a line to 30 files in `C:\nexumi_testfiles` (PowerShell: `1..30 \| % { "x" \| Add-Content "C:\nexumi_testfiles\f$_.txt" }`, twice) — no encryption | editing 2–3 files |

Atomic Red Team can be used for further tests of the same techniques; review each test before running it and
restrict it to the lab VMs.

## Procedure
1. Snapshot VMs. Phase A: default rules. Phase B: custom rules (see SETUP step 8).
2. Before each run, note the UTC time; after it, wait ≥ 2 minutes.
3. Copy `/var/ossec/logs/alerts/alerts.json` from the manager after each phase.
4. `python3 eval/evaluate.py --runs eval/test_runs.csv --alerts alerts_phaseA.json alerts_phaseB.json`
5. Put `eval/results.md`, dashboard screenshots and `nexumi-response.log` in the final report.

## Response-module test
Set `NEXUMI_DRY_RUN=1` first, brute-force the Linux endpoint from Kali, confirm the log says BLOCK, then remove
dry-run, repeat, verify with `sudo iptables -L INPUT -n`, and confirm auto-unblock after the 600 s timeout.
Verify an allow-listed IP is never blocked.
