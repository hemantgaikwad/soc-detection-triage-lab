# PB-001: SSH Brute Force Response Playbook

- **Rule ID:** `SOC-T1110` | **MITRE ATT&CK:** `T1110.001` (Password Guessing)
- **Trigger:** >= 5 failed SSH login attempts from a single IP within 5 minutes.

## Triage Steps (L1 — Target: 10 min)
1. **Validate Source IP:** Check if internal scanner/monitoring host or external IP via AbuseIPDB / threat intel.
2. **Check for Compromise:** Look for any `Accepted password` or `Accepted publickey` from the same `src_ip` within +/- 1 hour.
   - **If successful login occurred -> Escalate to L2 immediately as CRITICAL.**
3. **Check Targeted Accounts:** Note whether valid accounts (e.g., `backup`, `devops`, `root`) or invalid usernames were targeted.

## Containment & Remediation (L2)
- Block malicious source IP at perimeter firewall / security group / `fail2ban`.
- If login succeeded: terminate active SSH session, rotate credentials, inspect `~/.ssh/authorized_keys`, cron jobs, and bash history for post-exploitation.
- Harden SSH: enforce key-based authentication, disable `PasswordAuthentication` and `PermitRootLogin`, deploy MFA on bastion hosts.

## Closure Criteria
- No further auth attempts from `src_ip` after block.
- Compromised accounts rotated (if applicable) and incident report saved to `incident-reports/`.
