"""Rule-based SOC Detection Engine, Deduplicator, and IR Report Generator.

Evaluates Windows Sysmon and Linux SSH authentication telemetry against rules
matching the Sigma, Splunk SPL, Sentinel KQL, and Wazuh XML definitions in
detection-rules/, then enriches IOCs and writes Markdown Incident Reports.
"""

from __future__ import annotations

import base64
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from automation.enrich import enrich_domain, enrich_ip

POWERSHELL_FLAGS = ("-enc", "-encodedcommand", "-w hidden", "-windowstyle hidden", "downloadstring", "iex(", "invoke-expression")
LEGIT_PS_PARENTS = ("intunewindowsagent.exe", "ccmexec.exe")
SUSPICIOUS_PATHS = ("\\appdata\\", "\\temp\\", "\\users\\public\\", "powershell")
LSASS_ACCESS_MASKS = {"0x1010", "0x1410", "0x1fffff", "0x1f3fff"}
EXCLUDED_LSASS_SOURCES = ("\\msmpeng.exe", "\\windows defender\\", "\\csrss.exe")
OFFICE_PARENTS = ("\\winword.exe", "\\excel.exe", "\\powerpnt.exe", "\\outlook.exe")
SCRIPT_CHILDREN = ("\\cmd.exe", "\\powershell.exe", "\\pwsh.exe", "\\wscript.exe", "\\cscript.exe", "\\mshta.exe", "\\rundll32.exe")

SEVERITY_SCORES = {"CRITICAL": 95, "HIGH": 78, "MEDIUM": 52, "LOW": 25}


def _parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def decode_encoded_powershell(cmdline: str) -> str | None:
    """Best-effort UTF-16LE base64 decoder for PowerShell -EncodedCommand payloads."""
    match = re.search(r"-(?:enc|encodedcommand)\s+([A-Za-z0-9+/=]{12,})", cmdline, re.IGNORECASE)
    if not match:
        return None
    b64 = match.group(1)
    try:
        raw = base64.b64decode(b64, validate=False)
        decoded = raw.decode("utf-16le", errors="ignore").strip("\x00").strip()
        return decoded if decoded else None
    except Exception:
        return None


def detect_ssh_brute_force(events: list[dict[str, Any]], threshold: int = 5, window_sec: int = 300) -> list[dict[str, Any]]:
    """[T1110] Detect >= threshold failed SSH logins within window_sec by src_ip."""
    by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in events:
        if ev.get("source") == "sshd" and ev.get("src_ip"):
            by_ip[ev["src_ip"]].append(ev)

    alerts: list[dict[str, Any]] = []
    for src_ip, ip_events in by_ip.items():
        ip_events.sort(key=lambda e: e["timestamp"])
        failed = [e for e in ip_events if e.get("event_type") == "ssh_failed_login"]
        if len(failed) < threshold:
            continue

        # Check sliding 5-minute window
        t_first = _parse_ts(failed[0]["timestamp"])
        in_window = [e for e in failed if (_parse_ts(e["timestamp"]) - t_first).total_seconds() <= window_sec]
        if len(in_window) < threshold:
            continue

        t_last_fail = _parse_ts(in_window[-1]["timestamp"])
        successes_after = [
            e for e in ip_events
            if e.get("event_type") == "ssh_accepted_login" and _parse_ts(e["timestamp"]) >= t_first
        ]
        targeted_users = sorted({e.get("user", "unknown") for e in in_window})
        compromised = len(successes_after) > 0
        severity = "CRITICAL" if compromised else "HIGH"
        intel = [enrich_ip(src_ip)]

        alerts.append(
            {
                "rule_id": "SOC-T1110",
                "title": (
                    f"SSH Brute Force with Successful Login ({src_ip})"
                    if compromised
                    else f"SSH Brute Force Attempt ({src_ip})"
                ),
                "severity": severity,
                "risk_score": min(100, SEVERITY_SCORES[severity] + (5 if intel[0]["verdict"] == "malicious" else 0)),
                "mitre_id": "T1110.001",
                "tactic": "Credential Access",
                "host": in_window[0].get("host", "unknown"),
                "user": successes_after[0].get("user") if compromised else ",".join(targeted_users),
                "timestamp": in_window[0]["timestamp"],
                "end_timestamp": successes_after[-1]["timestamp"] if compromised else t_last_fail.isoformat().replace("+00:00", "Z"),
                "playbook": "playbooks/PB-001-brute-force.md",
                "summary": (
                    f"Detected {len(in_window)} failed SSH login attempts from {src_ip} targeting "
                    f"[{', '.join(targeted_users)}]"
                    + (
                        f", followed by a SUCCESSFUL login as '{successes_after[0].get('user')}' at {successes_after[0]['timestamp']}."
                        if compromised
                        else " within 5 minutes."
                    )
                ),
                "evidence": [e.get("raw", "") for e in in_window[:6]] + [e.get("raw", "") for e in successes_after],
                "iocs": [{"type": "ip", "value": src_ip}],
                "enrichment": intel,
                "recommended_actions": [
                    f"Block source IP {src_ip} at perimeter firewall / fail2ban.",
                    "Reset credentials and revoke SSH keys for compromised account(s)." if compromised else "Verify no successful logins occurred from source IP.",
                    "Enforce SSH key-only authentication and disable password/root logins.",
                ],
                "raw_labels": sorted({e.get("label", "unlabeled") for e in in_window + successes_after}),
            }
        )
    return alerts


def detect_sysmon_threats(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Run all Windows Sysmon detection rules and enrich IOCs."""
    alerts: list[dict[str, Any]] = []

    for ev in events:
        if ev.get("source") != "sysmon":
            continue
        eid = ev.get("event_id")
        image = str(ev.get("image", ""))
        parent = str(ev.get("parent_image", ""))
        cmdline = str(ev.get("command_line", ""))
        image_l = image.lower()
        parent_l = parent.lower()
        cmdline_l = cmdline.lower()

        iocs: list[dict[str, str]] = []
        intel: list[dict[str, Any]] = []
        if ev.get("dst_ip"):
            iocs.append({"type": "ip", "value": ev["dst_ip"]})
            intel.append(enrich_ip(ev["dst_ip"]))
        if ev.get("domain"):
            iocs.append({"type": "domain", "value": ev["domain"]})
            intel.append(enrich_domain(ev["domain"]))

        # [T1566.001] Office Application Spawning Script Interpreter / LOLBin
        if eid == 1 and any(parent_l.endswith(p) for p in OFFICE_PARENTS) and any(image_l.endswith(c) for c in SCRIPT_CHILDREN):
            decoded = decode_encoded_powershell(cmdline)
            evidence = [f"Parent: {parent}", f"Image: {image}", f"CommandLine: {cmdline}"]
            if decoded:
                evidence.append(f"Decoded PowerShell Payload: {decoded}")
            alerts.append(
                {
                    "rule_id": "SOC-T1566.001",
                    "title": f"Office App Spawned {Path(image.replace(chr(92), '/')).name} on {ev.get('host')}",
                    "severity": "HIGH",
                    "risk_score": 88 if decoded else 80,
                    "mitre_id": "T1566.001",
                    "tactic": "Initial Access",
                    "host": ev.get("host", "unknown"),
                    "user": ev.get("user", "unknown"),
                    "timestamp": ev["timestamp"],
                    "end_timestamp": ev["timestamp"],
                    "playbook": "playbooks/PB-005-phishing-triage.md",
                    "summary": f"{parent} spawned {image} under user {ev.get('user')}, strongly indicating a weaponized phishing attachment or macro.",
                    "evidence": evidence,
                    "iocs": iocs,
                    "enrichment": intel,
                    "recommended_actions": [
                        f"Isolate endpoint {ev.get('host')} via EDR.",
                        "Locate the originating email/attachment and purge across all mailboxes.",
                        "Block any associated C2 domains or IP addresses at DNS/proxy.",
                    ],
                    "raw_labels": [ev.get("label", "unlabeled")],
                }
            )

        # [T1059.001] Suspicious Encoded / Hidden PowerShell
        if eid == 1 and image_l.endswith(("\\powershell.exe", "\\pwsh.exe")):
            if any(flag in cmdline_l for flag in POWERSHELL_FLAGS) and not any(p in parent_l for p in LEGIT_PS_PARENTS):
                decoded = decode_encoded_powershell(cmdline)
                evidence = [f"Parent: {parent}", f"CommandLine: {cmdline}"]
                if decoded:
                    evidence.append(f"Decoded PowerShell Payload: {decoded}")
                alerts.append(
                    {
                        "rule_id": "SOC-T1059.001",
                        "title": f"Suspicious Encoded/Hidden PowerShell on {ev.get('host')}",
                        "severity": "HIGH",
                        "risk_score": 85 if decoded else 76,
                        "mitre_id": "T1059.001",
                        "tactic": "Execution",
                        "host": ev.get("host", "unknown"),
                        "user": ev.get("user", "unknown"),
                        "timestamp": ev["timestamp"],
                        "end_timestamp": ev["timestamp"],
                        "playbook": "playbooks/PB-002-suspicious-powershell.md",
                        "summary": f"PowerShell launched with obfuscated or hidden execution flags by {ev.get('user')}.",
                        "evidence": evidence,
                        "iocs": iocs,
                        "enrichment": intel,
                        "recommended_actions": [
                            "Review decoded PowerShell payload and trace parent process tree.",
                            "Block downloaded stage-2 domains/IPs and quarantine dropped scripts.",
                            "Check for follow-on persistence or credential-access events.",
                        ],
                        "raw_labels": [ev.get("label", "unlabeled")],
                    }
                )

        # [T1053.005] Scheduled Task Persistence
        if eid == 1 and image_l.endswith("\\schtasks.exe") and "/create" in cmdline_l and "/tr" in cmdline_l:
            if any(p in cmdline_l for p in SUSPICIOUS_PATHS):
                alerts.append(
                    {
                        "rule_id": "SOC-T1053.005",
                        "title": f"Scheduled Task Persistence Created on {ev.get('host')}",
                        "severity": "HIGH",
                        "risk_score": 78,
                        "mitre_id": "T1053.005",
                        "tactic": "Persistence",
                        "host": ev.get("host", "unknown"),
                        "user": ev.get("user", "unknown"),
                        "timestamp": ev["timestamp"],
                        "end_timestamp": ev["timestamp"],
                        "playbook": "playbooks/PB-004-persistence.md",
                        "summary": "schtasks.exe created a scheduled task referencing a script or user-writable staging path.",
                        "evidence": [f"Parent: {parent}", f"CommandLine: {cmdline}"],
                        "iocs": iocs,
                        "enrichment": intel,
                        "recommended_actions": [
                            "Inspect and remove unauthorized scheduled task via `schtasks /delete`.",
                            "Collect and hash the referenced payload script.",
                            "Audit endpoint for additional persistence mechanisms.",
                        ],
                        "raw_labels": [ev.get("label", "unlabeled")],
                    }
                )

        # [T1547.001] Registry Run Key Persistence
        if eid == 13:
            target_obj = str(ev.get("target_object", ""))
            details = str(ev.get("details", ""))
            if ("\\currentversion\\run\\" in target_obj.lower() or "\\currentversion\\runonce\\" in target_obj.lower()) and any(
                p in details.lower() for p in SUSPICIOUS_PATHS
            ):
                alerts.append(
                    {
                        "rule_id": "SOC-T1547.001",
                        "title": f"Registry Run Key Persistence on {ev.get('host')}",
                        "severity": "HIGH",
                        "risk_score": 75,
                        "mitre_id": "T1547.001",
                        "tactic": "Persistence",
                        "host": ev.get("host", "unknown"),
                        "user": ev.get("user", "unknown"),
                        "timestamp": ev["timestamp"],
                        "end_timestamp": ev["timestamp"],
                        "playbook": "playbooks/PB-004-persistence.md",
                        "summary": f"Registry autorun key modified to launch binary from user-writable path: {details}",
                        "evidence": [f"Image: {image}", f"TargetObject: {target_obj}", f"Details: {details}"],
                        "iocs": [{"type": "file_path", "value": details}],
                        "enrichment": intel,
                        "recommended_actions": [
                            "Delete unauthorized Registry Run key value.",
                            "Hash and quarantine the referenced binary/script.",
                            "Check SIEM for prior execution or lateral movement.",
                        ],
                        "raw_labels": [ev.get("label", "unlabeled")],
                    }
                )

        # [T1003.001] LSASS Memory Credential Dumping
        if eid == 10:
            src_img = str(ev.get("source_image", ""))
            tgt_img = str(ev.get("target_image", ""))
            access = str(ev.get("granted_access", "")).lower()
            if (
                tgt_img.lower().endswith("\\lsass.exe")
                and access in LSASS_ACCESS_MASKS
                and not any(ex in src_img.lower() for ex in EXCLUDED_LSASS_SOURCES)
            ):
                alerts.append(
                    {
                        "rule_id": "SOC-T1003.001",
                        "title": f"LSASS Memory Access by {Path(src_img.replace(chr(92), '/')).name} on {ev.get('host')}",
                        "severity": "CRITICAL",
                        "risk_score": 96,
                        "mitre_id": "T1003.001",
                        "tactic": "Credential Access",
                        "host": ev.get("host", "unknown"),
                        "user": ev.get("user", "unknown"),
                        "timestamp": ev["timestamp"],
                        "end_timestamp": ev["timestamp"],
                        "playbook": "playbooks/PB-003-credential-dumping.md",
                        "summary": f"Non-system process {src_img} accessed lsass.exe with high-privilege mask {access}.",
                        "evidence": [f"SourceImage: {src_img}", f"TargetImage: {tgt_img}", f"GrantedAccess: {access}"],
                        "iocs": [{"type": "file_path", "value": src_img}],
                        "enrichment": intel,
                        "recommended_actions": [
                            f"IMMEDIATELY isolate {ev.get('host')} from the network.",
                            "Rotate passwords & revoke Kerberos TGTs (consider double KRBTGT reset if DA exposed).",
                            "Preserve memory dump and collect EDR timeline for IR investigation.",
                        ],
                        "raw_labels": [ev.get("label", "unlabeled")],
                    }
                )

        if eid == 1 and "comsvcs" in cmdline_l and "minidump" in cmdline_l:
            alerts.append(
                {
                    "rule_id": "SOC-T1003.001-COMSVCS",
                    "title": f"comsvcs.dll MiniDump LSASS Attempt on {ev.get('host')}",
                    "severity": "CRITICAL",
                    "risk_score": 97,
                    "mitre_id": "T1003.001",
                    "tactic": "Credential Access",
                    "host": ev.get("host", "unknown"),
                    "user": ev.get("user", "unknown"),
                    "timestamp": ev["timestamp"],
                    "end_timestamp": ev["timestamp"],
                    "playbook": "playbooks/PB-003-credential-dumping.md",
                    "summary": "rundll32.exe invoked comsvcs.dll MiniDump to dump process memory (classic LSASS credential-dumping technique).",
                    "evidence": [f"Image: {image}", f"CommandLine: {cmdline}"],
                    "iocs": [{"type": "file_path", "value": "C:\\Users\\Public\\lsass.dmp"}],
                    "enrichment": intel,
                    "recommended_actions": [
                        f"IMMEDIATELY isolate {ev.get('host')}.",
                        "Delete/preserve dump artifact and initiate credential rotation for logged-on accounts.",
                        "Hunt across all endpoints for comsvcs.dll MiniDump command lines.",
                    ],
                    "raw_labels": [ev.get("label", "unlabeled")],
                }
            )

    return alerts


def assign_alert_ids(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort alerts by severity/risk descending and assign stable ALERT-### IDs."""
    sorted_alerts = sorted(alerts, key=lambda a: (a["risk_score"], a["timestamp"]), reverse=True)
    for idx, alert in enumerate(sorted_alerts, start=1):
        alert["alert_id"] = f"ALERT-{idx:03d}"
    return sorted_alerts


def render_incident_report_md(
    incident_id: str,
    title: str,
    alerts: list[dict[str, Any]],
    phishing_results: list[dict[str, Any]] | None = None,
) -> str:
    """Generate a polished, recruiter-ready Markdown Incident Response Report."""
    severity_order = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0}
    max_sev = max((a["severity"] for a in alerts), key=lambda s: severity_order.get(s, 0))
    hosts = sorted({a["host"] for a in alerts})
    users = sorted({a["user"] for a in alerts})
    mitre_ids = sorted({a["mitre_id"] for a in alerts})
    tactics = sorted({a["tactic"] for a in alerts})

    lines: list[str] = [
        f"# Incident Report: {incident_id} — {title}",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| **Incident ID** | `{incident_id}` |",
        f"| **Severity** | **{max_sev}** |",
        f"| **Status** | Contained (Simulated Lab Exercise) |",
        f"| **Affected Host(s)** | {', '.join(f'`{h}`' for h in hosts)} |",
        f"| **Affected Account(s)** | {', '.join(f'`{u}`' for u in users)} |",
        f"| **MITRE ATT&CK Techniques** | {', '.join(f'`{m}`' for m in mitre_ids)} |",
        f"| **Tactics Observed** | {', '.join(tactics)} |",
        f"| **Alert Count** | {len(alerts)} correlated alerts |",
        f"| **Report Generated** | {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} |",
        "",
        "## 1. Executive Summary",
        f"During routine SIEM monitoring, **{len(alerts)} correlated detection(s)** fired involving "
        f"{', '.join(hosts)}. Activity aligned with MITRE ATT&CK tactics ({', '.join(tactics)}) and was "
        f"classified as **{max_sev}** severity based on alert correlation and threat intelligence enrichment.",
        "",
        "## 2. Attack Timeline",
        "| Timestamp (UTC) | Alert ID | Rule / MITRE | Severity | Summary |",
        "| --- | --- | --- | --- | --- |",
    ]
    for a in sorted(alerts, key=lambda x: x["timestamp"]):
        lines.append(
            f"| `{a['timestamp']}` | `{a['alert_id']}` | `{a['rule_id']}` (`{a['mitre_id']}`) | **{a['severity']}** | {a['summary']} |"
        )

    lines.extend(["", "## 3. Evidence & Indicators of Compromise (IOCs)"])
    seen_iocs: set[tuple[str, str]] = set()
    ioc_rows: list[str] = []
    for a in alerts:
        for ioc in a.get("iocs", []):
            key = (ioc["type"], ioc["value"])
            if key not in seen_iocs:
                seen_iocs.add(key)
                enr = next((e for e in a.get("enrichment", []) if e["indicator"] == ioc["value"]), None)
                verdict = f"{enr['verdict']} (score {enr['reputation_score']}/100)" if enr else "review"
                ioc_rows.append(f"| `{ioc['type']}` | `{ioc['value']}` | {verdict} |")

    if ioc_rows:
        lines.extend(["| Type | Indicator | Threat Intel Verdict |", "| --- | --- | --- |"])
        lines.extend(ioc_rows)
    else:
        lines.append("_No external IOCs extracted._")

    lines.extend(["", "### Key Technical Evidence"])
    for a in sorted(alerts, key=lambda x: x["timestamp"]):
        lines.append(f"- **`{a['alert_id']}` ({a['title']}):**")
        for ev in a.get("evidence", []):
            lines.append(f"  - `{ev}`")

    if phishing_results:
        lines.extend(["", "## 4. Correlated Phishing Email Analysis"])
        for pr in phishing_results:
            if pr["verdict"] == "BENIGN":
                continue
            lines.extend(
                [
                    f"- **Sample:** `{pr['file']}` — Verdict: **{pr['verdict']}** (Risk Score: `{pr['risk_score']}/100`)",
                    f"  - **From:** `{pr['from']}` | **Reply-To:** `{pr['reply_to']}`",
                    f"  - **Auth:** SPF=`{pr['authentication']['spf']}`, DKIM=`{pr['authentication']['dkim']}`, DMARC=`{pr['authentication']['dmarc']}`",
                    *[f"  - Finding: {f}" for f in pr["findings"]],
                ]
            )

    lines.extend(["", "## 5. Containment, Eradication & Recovery"])
    seen_actions: set[str] = set()
    for a in alerts:
        for act in a.get("recommended_actions", []):
            if act not in seen_actions:
                seen_actions.add(act)
                lines.append(f"- [ ] {act}")

    lines.extend(
        [
            "",
            "## 6. Lessons Learned & Detection Tuning",
            "- Verify benign baselines (e.g., Intune `IntuneWindowsAgent.exe` and Defender `MsMpEng.exe`) remain excluded by full signed path to prevent alert fatigue.",
            "- Add automated SOAR blocking rules for high-confidence external brute-force IPs (>5 failures + threat intel match).",
            "- Ensure MFA and passwordless/key-based SSH access are enforced across all exposed hosts.",
            "",
        ]
    )
    return "\n".join(lines)
