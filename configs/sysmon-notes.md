# Sysmon Event IDs & Tuning Notes

This lab prioritizes high-signal Sysmon telemetry that maps directly to real SOC L1/L2 triage workflows.

| Event ID | Name | Used For | Key Fields to Inspect |
| :---: | --- | --- | --- |
| **1** | Process Creation | `T1059.001`, `T1053.005`, `T1566.001` | `Image`, `ParentImage`, `CommandLine`, `Hashes`, `User` |
| **3** | Network Connection | C2 callbacks / post-exploitation correlation | `SourceIp`, `DestinationIp`, `DestinationPort`, `Image` |
| **7** | Image Loaded | DLL side-loading / `comsvcs.dll` | `ImageLoaded`, `Signed`, `Signature` |
| **10** | ProcessAccess | `T1003.001` (LSASS memory access) | `SourceImage`, `TargetImage`, `GrantedAccess` |
| **11** | FileCreate | Dropped payloads in `AppData`/`Temp` | `TargetFilename`, `Image` |
| **13** | RegistryEvent (Value Set) | `T1547.001` (Run/RunOnce keys) | `TargetObject`, `Details`, `Image` |
| **22** | DNSEvent | Phishing domain / C2 lookup correlation | `QueryName`, `QueryResults`, `Image` |

## False-Positive Tuning Checklist
1. **Baseline first:** Run endpoints for 48 hours and record noisy benign processes (e.g., Intune, SCCM, AV engines).
2. **Exclude by full path + signer**, never by process filename alone (prevents masquerading bypasses).
3. **Preserve high-risk combos:** Never blanket-exclude `powershell.exe` or `schtasks.exe`; exclude narrow `ParentImage` + `CommandLine` patterns instead.
4. **Review monthly:** Track alert precision (True Positives / Total Alerts) and retire or tighten rules below 30% precision.
