# PB-002: Suspicious PowerShell Execution Playbook

- **Rule ID:** `SOC-T1059.001` | **MITRE ATT&CK:** `T1059.001` (PowerShell)
- **Trigger:** PowerShell launched with `-enc`, `-w hidden`, `DownloadString`, or `IEX`.

## Triage Steps (L1)
1. **Decode Payload:** Decode any Base64 UTF-16LE `-EncodedCommand` string (automated by `automation/log_detector.py`).
2. **Check Parent Process:** Legitimate Intune/SCCM agents (`IntuneWindowsAgent.exe`, `ccmexec.exe`) may be benign; Office apps (`WINWORD.EXE`, `EXCEL.EXE`) are **high-confidence malicious**.
3. **Inspect Network IOCs:** Extract URLs/domains/IPs from decoded command and check Sysmon Event ID 3 / 22.

## Containment & Remediation (L2)
- Isolate affected host if payload downloads external stage-2 code or attempts C2.
- Block malicious URLs/domains/IPs at DNS and web proxy.
- Hunt SIEM for the same hash/domain/command pattern across all endpoints.
- Check for follow-on persistence (`T1053.005`, `T1547.001`) and credential access (`T1003.001`).
