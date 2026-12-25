# PB-003: LSASS Credential Dumping Playbook

- **Rule ID:** `SOC-T1003.001` | **MITRE ATT&CK:** `T1003.001` (LSASS Memory)
- **Severity:** **CRITICAL**

## Triage Steps (L1 -> Immediate L2 Escalation)
1. **Verify Source Process:** Confirm `SourceImage` is not a verified AV/EDR engine (`MsMpEng.exe`) or core OS process (`csrss.exe`).
2. **Inspect Command Line:** Look for `comsvcs.dll MiniDump`, `procdump`, `sekurlsa`, or unexpected dump files (`*.dmp`) in `C:\Users\Public\` or `Temp`.
3. **Identify Exposure Scope:** Determine all accounts with active logon sessions or cached credentials on the host at the time of the event.

## Containment & Eradication
- **Immediately isolate the host** from the network (preserve memory & volatile artifacts first if required by IR policy).
- Reset passwords and revoke active tokens/Kerberos TGTs for all exposed accounts.
- If a Domain Admin account was logged on, escalate to Incident Commander for **double KRBTGT password reset**.
- Hunt environment-wide for lateral movement (`Event ID 4624` Type 3/10) originating from the compromised host.
