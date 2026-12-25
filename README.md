# SOC Detection, Automated Triage & Home Lab Portfolio

A job-ready **Security Operations Center (SOC) Analyst (L1/L2)** portfolio project combining:
- **Multi-SIEM Detection Rules** in **Sigma**, **Splunk SPL**, **Microsoft Sentinel KQL**, and **Wazuh XML**
- **Automated Python Detection & Triage Engine** (zero external dependencies, optional live **VirusTotal** / **AbuseIPDB** API enrichment)
- **Phishing `.eml` Analyzer** (SPF/DKIM/DMARC, `From`/`Reply-To` spoofing, lookalike domains, double-extension attachments, SHA-256 hashing)
- **Incident Response Playbooks (`PB-001` – `PB-005`)** & auto-generated **Incident Reports (`IR-2026-001` – `IR-2026-003`)**
- **Full VM-based Home SOC Lab Deployment Guide** (Wazuh, Sysmon, Ubuntu, Kali Linux)

---

## Architecture

```mermaid
flowchart LR
    A["Windows + Sysmon / Ubuntu SSH"] --> B["SIEM (Wazuh / Splunk / Sentinel)"]
    C["Suspicious .eml Emails"] --> D["Phishing Analyzer (Python)"]
    B --> E["Detection Rules (Sigma / SPL / KQL / XML)"]
    E --> F["Python Triage Engine (Base64 Decode + FP Tuning)"]
    D --> G["IOC Enrichment (VT / AbuseIPDB / Offline Feed)"]
    F --> G
    G --> H["Alert JSON + Incident Reports + Playbooks"]
```

---

## MITRE ATT&CK Coverage

| Technique ID | Tactic | Detection | Sigma | SPL | KQL | Wazuh | Playbook |
| --- | --- | --- | :---: | :---: | :---: | :---: | --- |
| `T1110.001` | Credential Access | SSH Brute Force + Post-Brute-Force Compromise | ✅ | ✅ | ✅ | ✅ | [PB-001](playbooks/PB-001-brute-force.md) |
| `T1059.001` | Execution | Encoded / Hidden PowerShell + Auto Base64 Decode | ✅ | ✅ | ✅ | ✅ | [PB-002](playbooks/PB-002-suspicious-powershell.md) |
| `T1003.001` | Credential Access | LSASS Memory Access & `comsvcs.dll` MiniDump | ✅ | ✅ | ✅ | ✅ | [PB-003](playbooks/PB-003-credential-dumping.md) |
| `T1053.005` / `T1547.001` | Persistence | Scheduled Task & Registry Run Key Persistence | ✅ | ✅ | ✅ | ✅ | [PB-004](playbooks/PB-004-persistence.md) |
| `T1566.001` | Initial Access | Office Macro Child Process Spawn + `.eml` Analysis | ✅ | ✅ | ✅ | ✅ | [PB-005](playbooks/PB-005-phishing-triage.md) |

---

## Quick Start (Runs Anywhere — No Installs or API Keys Required)

```bash
# 1. Run full detection, enrichment & IR report pipeline on sample telemetry
python3 automation/run_pipeline.py

# 2. Run unit test suite (verifies all rules, FP exclusions, Base64 decode & phishing triage)
python3 -m unittest discover -s tests -v
```

### Sample Run Results
- **Events Ingested:** `21` (`10` Windows Sysmon, `11` Linux SSH auth; `7` benign noise events)
- **Alerts Triggered:** `8` (`0` false positives — `100.0%` precision on tuned lab telemetry)
- **Benign Noise Suppressed:** Intune PowerShell (`IntuneWindowsAgent.exe`), Defender LSASS access (`MsMpEng.exe`), and single user SSH typo
- **Emails Analyzed:** `2` (`1` flagged `MALICIOUS_PHISH`, `1` passed `BENIGN`)
- **Generated Incident Reports:**
  - `incident-reports/IR-2026-001-phishing-to-lsass-dump.md`
  - `incident-reports/IR-2026-002-ssh-brute-force-compromise.md`
  - `incident-reports/IR-2026-003-excel-mshta-execution.md`

### Optional Live Threat Intelligence Enrichment
Set environment variables to enable live API enrichment (automatically skips `.example` / RFC 5737 test IOCs):
```bash
export VIRUSTOTAL_API_KEY="your_vt_key"
export ABUSEIPDB_API_KEY="your_abuseipdb_key"
```

---

## Repository Structure

```text
soc-detection-triage-lab/
├── architecture/lab-setup-guide.md     # VirtualBox/VMware home lab blueprint
├── configs/sysmon-notes.md             # Key Sysmon Event IDs & FP tuning guide
├── detection-rules/
│   ├── sigma/                          # 5 portable Sigma YAML rules
│   ├── splunk/detection_queries.spl    # Splunk SPL queries
│   ├── sentinel-kql/detection_queries.kql  # Microsoft Sentinel KQL queries
│   └── wazuh/local_rules.xml           # Custom Wazuh XML rules
├── automation/
│   ├── generate_sample_data.py         # Safe RFC 5737 / .example telemetry generator
│   ├── enrich.py                       # VT / AbuseIPDB API + offline intel fallback
│   ├── phishing_analyzer.py            # .eml parser, SPF/DKIM/DMARC & IOC extractor
│   ├── log_detector.py                 # Detection engine, Base64 decoder & IR generator
│   └── run_pipeline.py                 # One-command runner
├── playbooks/                          # L1/L2 response playbooks (PB-001 to PB-005)
├── incident-reports/                   # Auto-generated Markdown IR reports
├── sample-data/                        # Generated Sysmon, SSH & .eml samples
├── output/triage_results.json          # Structured JSON alert & phishing output
└── tests/test_soc_pipeline.py          # Automated unittest suite
```

---

## Resume Bullet Points (Ready to Copy)
- Built an end-to-end **SOC Detection & Automated Triage Lab** mapping Windows Sysmon and Linux SSH telemetry to **6 MITRE ATT&CK techniques** across **Sigma, Splunk SPL, Microsoft Sentinel KQL, and Wazuh XML** rules.
- Engineered a zero-dependency **Python triage & phishing analyzer** that parses `.eml` headers (SPF/DKIM/DMARC), decodes obfuscated Base64 PowerShell payloads, enriches IOCs via **VirusTotal/AbuseIPDB**, and auto-generates structured Markdown incident reports.
- Reduced alert fatigue by tuning rule exclusions for signed endpoint agents (Intune, Defender) and user-typo logins, achieving **0 false positives** across mixed attack/benign test telemetry verified by unit tests.
- Authored **5 L1/L2 SOC playbooks** and **3 investigation reports** documenting attack timelines, IOC verdicts, containment steps, and remediation guidance.

> **Safety Note:** All IP addresses use RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), reserved `.example` domains, and harmless placeholder payloads. No live malware is included or executed.
