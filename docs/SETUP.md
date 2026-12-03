# Lab setup (Weeks 1–3)

## 1. Virtual network (VMware Workstation)
- Create a **host-only** network (e.g. 192.168.56.0/24). Do not bridge any VM; disable NAT on the Kali VM.
- VMs: `wazuh-server` (Ubuntu Server LTS, 4 vCPU/8 GB/50 GB), `win11-ep` (4 GB), `linux-ep` (2 GB), `kali` (2 GB).
- Take a snapshot of each VM once clean.

## 2. Wazuh server
Follow the current *Quickstart* in https://documentation.wazuh.com/ (all-in-one install script), then note the
admin password it prints and open `https://<server-ip>` for the dashboard.

## 3. Agents
Dashboard → *Add agent* generates the install command for Windows and Linux. Name them `win11-ep` and `linux-ep`
(these names are used in `test_runs.csv`).

## 4. Sysmon (Windows)
Install Sysmon with a community config (e.g. SwiftOnSecurity `sysmon-config` or Olaf Hartong `sysmon-modular`):
`sysmon64.exe -accepteula -i sysmonconfig.xml`
Then merge `wazuh/config/windows_agent_snippet.xml` into the agent `ossec.conf`, create `C:\nexumi_testfiles`,
and restart the Wazuh agent service. Enable Security auditing for *Logon* and *User Account Management*.

## 5. Linux endpoint
Merge `wazuh/config/linux_agent_snippet.xml`, `sudo mkdir /opt/nexumi_testfiles`, restart `wazuh-agent`.
Copy `response/nexumi_block.py` and `response/nexumi_allowlist.txt` to the agent:
```
sudo install -o root -g wazuh -m 750 nexumi_block.py /var/ossec/active-response/bin/
sudo install -o root -g wazuh -m 640 nexumi_allowlist.txt /var/ossec/etc/
```

## 6. Manager: rules, response, notifications
```
sudo install -o root -g wazuh -m 660 wazuh/rules/nexumi_rules.xml /var/ossec/etc/rules/
sudo install -o root -g wazuh -m 750 response/custom-nexumi response/custom-nexumi.py /var/ossec/integrations/
sudo install -o root -g wazuh -m 640 response/nexumi.conf.example /var/ossec/etc/nexumi.conf   # then edit secrets
# merge wazuh/config/manager_ossec_snippet.xml into /var/ossec/etc/ossec.conf
sudo systemctl restart wazuh-manager
```
Check `/var/ossec/logs/ossec.log` for rule-loading errors.

## 7. Validate every rule with wazuh-logtest
`sudo /var/ossec/bin/wazuh-logtest` → paste a sample log (e.g. a Sysmon event-1 JSON from the dashboard's
*Discover* view, or an sshd "Failed password" line) and confirm the expected `100xxx` rule fires. If a parent rule
ID or group differs in your Wazuh version, adjust `if_sid` / `if_group` accordingly.

## 8. Default-ruleset baseline
To run the "default" phase: `sudo mv /var/ossec/etc/rules/nexumi_rules.xml{,.disabled}` and restart the manager.
Restore the file for the "custom" phase.
