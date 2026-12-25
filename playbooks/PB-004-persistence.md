# PB-004: Persistence Mechanism Playbook

- **Rule IDs:** `SOC-T1053.005`, `SOC-T1547.001` | **MITRE ATT&CK:** `T1053.005` (Scheduled Task), `T1547.001` (Registry Run Keys)

## Triage Steps
1. **Inspect Target Action:** Review the scheduled task `/tr` target or Registry `Details` value. User-writable folders (`AppData`, `Temp`, `Users\Public`) are high risk.
2. **Trace Creator Process:** Determine whether the task/key was created by an approved software updater or a suspicious shell (`powershell.exe`, `cmd.exe`, `mshta.exe`).
3. **Check Hash Reputation:** Hash the referenced binary/script and query VirusTotal.

## Containment & Remediation
- Disable and remove unauthorized scheduled tasks (`schtasks /delete /tn <name> /f`) and Registry Run key entries.
- Quarantine the dropped payload and pivot on its parent process to locate the initial access vector.
- Re-scan the host for additional persistence (WMI subscriptions, Services, Startup folder).
