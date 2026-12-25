# PB-005: Phishing Email Triage Playbook

- **Rule ID:** `SOC-T1566.001` | **MITRE ATT&CK:** `T1566.001`, `T1566.002`

## Triage Steps (L1)
1. **Run Automated Analyzer:** Execute `phishing_analyzer.py` on the `.eml` file to check SPF/DKIM/DMARC, `From` vs `Reply-To` mismatch, lookalike domains, URLs, relay IPs, and attachment SHA-256 hashes.
2. **Determine Blast Radius:** Search email gateway logs for the same sender, subject, URL, or attachment hash to list all recipients.
3. **Correlate Endpoint Activity:** Check SIEM/Sysmon for Office apps spawning scripts (`WINWORD.EXE` / `EXCEL.EXE` -> `powershell.exe` / `mshta.exe`) or DNS/proxy hits to extracted URLs.

## Containment & Remediation
- Purge malicious message from all recipient mailboxes and block sender domain/relay IP at email gateway.
- If user **clicked** credential link: reset password, revoke MFA/SSO sessions, review sign-in logs.
- If user **opened** malicious attachment / child process spawned: isolate endpoint immediately and trigger PB-002 / PB-003.
