# Incident Report: IR-2026-002 — External SSH Brute Force Resulting in Account Compromise

| Field | Value |
| --- | --- |
| **Incident ID** | `IR-2026-002` |
| **Severity** | **CRITICAL** |
| **Status** | Contained (Simulated Lab Exercise) |
| **Affected Host(s)** | `prod-web-01` |
| **Affected Account(s)** | `backup` |
| **MITRE ATT&CK Techniques** | `T1110.001` |
| **Tactics Observed** | Credential Access |
| **Alert Count** | 1 correlated alerts |
| **Report Generated** | 2026-12-25 06:53 UTC |

## 1. Executive Summary
During routine SIEM monitoring, **1 correlated detection(s)** fired involving prod-web-01. Activity aligned with MITRE ATT&CK tactics (Credential Access) and was classified as **CRITICAL** severity based on alert correlation and threat intelligence enrichment.

## 2. Attack Timeline
| Timestamp (UTC) | Alert ID | Rule / MITRE | Severity | Summary |
| --- | --- | --- | --- | --- |
| `2026-12-25T09:40:10Z` | `ALERT-001` | `SOC-T1110` (`T1110.001`) | **CRITICAL** | Detected 7 failed SSH login attempts from 203.0.113.45 targeting [admin, backup, deploy, root, svc_web, ubuntu], followed by a SUCCESSFUL login as 'backup' at 2026-12-25T09:42:12Z. |

## 3. Evidence & Indicators of Compromise (IOCs)
| Type | Indicator | Threat Intel Verdict |
| --- | --- | --- |
| `ip` | `203.0.113.45` | malicious (score 92/100) |

### Key Technical Evidence
- **`ALERT-001` (SSH Brute Force with Successful Login (203.0.113.45)):**
  - `Failed password for invalid user root from 203.0.113.45 port 41000 ssh2`
  - `Failed password for invalid user admin from 203.0.113.45 port 41001 ssh2`
  - `Failed password for invalid user ubuntu from 203.0.113.45 port 41002 ssh2`
  - `Failed password for invalid user deploy from 203.0.113.45 port 41003 ssh2`
  - `Failed password for invalid user root from 203.0.113.45 port 41004 ssh2`
  - `Failed password for invalid user backup from 203.0.113.45 port 41005 ssh2`
  - `Accepted password for backup from 203.0.113.45 port 41099 ssh2`

## 5. Containment, Eradication & Recovery
- [ ] Block source IP 203.0.113.45 at perimeter firewall / fail2ban.
- [ ] Reset credentials and revoke SSH keys for compromised account(s).
- [ ] Enforce SSH key-only authentication and disable password/root logins.

## 6. Lessons Learned & Detection Tuning
- Verify benign baselines (e.g., Intune `IntuneWindowsAgent.exe` and Defender `MsMpEng.exe`) remain excluded by full signed path to prevent alert fatigue.
- Add automated SOAR blocking rules for high-confidence external brute-force IPs (>5 failures + threat intel match).
- Ensure MFA and passwordless/key-based SSH access are enforced across all exposed hosts.
