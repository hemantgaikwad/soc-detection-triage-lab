# Home SOC Lab Setup Guide

This guide walks through deploying the full VM-based Home SOC Lab that pairs with the Python detection/triage engine in this repository.

## Minimum Hardware
- **RAM:** 16 GB recommended (8 GB possible with lightweight Ubuntu + Wazuh)
- **Disk:** 80–100 GB free SSD space
- **Hypervisor:** VirtualBox or VMware Workstation Player

## Lab Topology (Isolated Host-Only Network: `192.168.56.0/24`)

| VM | OS | Static IP | Role | Resources |
| --- | --- | --- | --- | --- |
| `wazuh-siem` | Ubuntu Server 22.04 | `192.168.56.10` | Wazuh Manager + Indexer + Dashboard | 4 vCPU, 6 GB RAM |
| `win10-victim` | Windows 10/11 Eval | `192.168.56.20` | Endpoint with Sysmon + Wazuh Agent | 2 vCPU, 4 GB RAM |
| `ubuntu-victim` | Ubuntu Server 22.04 | `192.168.56.21` | SSH server with Wazuh Agent | 1 vCPU, 1 GB RAM |
| `kali-attacker` | Kali Linux | `192.168.56.30` | Attack simulation (nmap, hydra, Atomic Red Team) | 2 vCPU, 2 GB RAM |

> **Safety:** Keep all lab VMs on a **Host-Only** or **Internal Network** adapter so simulated attacks never leave your lab.

## Deployment Steps

### 1. Deploy Wazuh All-in-One
```bash
curl -sO https://packages.wazuh.com/4.9/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
```
Copy `detection-rules/wazuh/local_rules.xml` into `/var/ossec/etc/rules/local_rules.xml`, validate, and restart:
```bash
sudo /var/ossec/bin/wazuh-logtest
sudo systemctl restart wazuh-manager
```

### 2. Configure Windows Endpoint + Sysmon
1. Download Sysmon from Microsoft Sysinternals and a baseline config (e.g., SwiftOnSecurity `sysmonconfig-export.xml`).
2. Install Sysmon as Administrator:
   ```powershell
   Sysmon64.exe -accepteula -i sysmonconfig-export.xml
   ```
3. Install the Wazuh Agent pointing to `192.168.56.10` and enable the `Microsoft-Windows-Sysmon/Operational` eventchannel inside `ossec.conf`.

### 3. Simulate Attacks Safely (Atomic Red Team / Kali)
- **T1110 (SSH Brute Force):** Run `hydra` against a dedicated test user on `ubuntu-victim` (`192.168.56.21`).
- **T1059.001 (Encoded PowerShell):** Execute a harmless Base64-encoded `Write-Output "SOC-Lab-Test"`.
- **T1053.005 (Scheduled Task):** Create a benign test task pointing to `%TEMP%\test.ps1`, then delete it.
- **T1003.001 (LSASS):** Use **Atomic Red Team** test `T1003.001` inside a snapshot-backed VM (never on production hosts).
- **T1566.001 (Phishing Macro Spawn):** Simulate spawning `powershell.exe` from a benign test macro or replay the generated Sysmon JSON via `automation/run_pipeline.py`.

### 4. Export Alerts & Run Automated Triage
Export alert JSON from Wazuh/Splunk/Sentinel or run directly on the included sample logs:
```bash
python3 automation/run_pipeline.py
```

### 5. Optional SOAR Integration (Shuffle / Discord / Slack)
Wire Wazuh's `integratord` webhook to Shuffle or a lightweight webhook listener running `automation/enrich.py` with `VIRUSTOTAL_API_KEY` and `ABUSEIPDB_API_KEY` set in environment variables.
