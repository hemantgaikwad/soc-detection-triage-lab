"""One-command runner for the SOC Detection & Triage Lab pipeline.

Usage:
    python3 automation/run_pipeline.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from automation.generate_sample_data import generate_all
from automation.log_detector import (
    assign_alert_ids,
    detect_ssh_brute_force,
    detect_sysmon_threats,
    render_incident_report_md,
)
from automation.phishing_analyzer import analyze_eml

OUTPUT_DIR = BASE_DIR / "output"
REPORTS_DIR = BASE_DIR / "incident-reports"


def run(allow_live_intel: bool = False) -> dict:
    paths = generate_all()
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    sysmon_events = json.loads(paths["sysmon"].read_text(encoding="utf-8"))
    ssh_events = json.loads(paths["ssh"].read_text(encoding="utf-8"))

    alerts = assign_alert_ids(
        detect_sysmon_threats(sysmon_events) + detect_ssh_brute_force(ssh_events)
    )

    phishing_results = [
        analyze_eml(eml_file, allow_live_intel=allow_live_intel)
        for eml_file in sorted(paths["emails_dir"].glob("*.eml"))
    ]

    # Compute precision / FP suppression summary from ground-truth labels
    attack_sysmon = [e for e in sysmon_events if e.get("label", "").startswith("attack")]
    benign_sysmon = [e for e in sysmon_events if e.get("label", "").startswith("benign")]
    fp_alerts = [a for a in alerts if all(l.startswith("benign") for l in a.get("raw_labels", []))]

    severity_counts = {
        sev: sum(1 for a in alerts if a["severity"] == sev)
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    }

    summary = {
        "total_events_ingested": len(sysmon_events) + len(ssh_events),
        "sysmon_events": len(sysmon_events),
        "ssh_events": len(ssh_events),
        "benign_noise_events": len(benign_sysmon) + sum(1 for e in ssh_events if e.get("label", "").startswith("benign")),
        "attack_sysmon_events": len(attack_sysmon),
        "total_alerts": len(alerts),
        "false_positives": len(fp_alerts),
        "alert_precision_pct": round(((len(alerts) - len(fp_alerts)) / len(alerts) * 100), 1) if alerts else 100.0,
        "severity_counts": severity_counts,
        "mitre_techniques_detected": sorted({a["mitre_id"] for a in alerts}),
        "emails_analyzed": len(phishing_results),
        "phishing_flagged": sum(1 for p in phishing_results if p["verdict"] != "BENIGN"),
    }

    payload = {
        "summary": summary,
        "alerts": alerts,
        "phishing_analysis": phishing_results,
    }
    (OUTPUT_DIR / "triage_results.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")

    # Generate 3 realistic Incident Response Reports
    fin_alerts = [a for a in alerts if a["host"] == "WKSTN-FIN-01"]
    if fin_alerts:
        (REPORTS_DIR / "IR-2026-001-phishing-to-lsass-dump.md").write_text(
            render_incident_report_md(
                "IR-2026-001",
                "Phishing Macro to Encoded PowerShell, Persistence & LSASS Dump",
                fin_alerts,
                phishing_results=phishing_results,
            ),
            encoding="utf-8",
        )

    ssh_alerts = [a for a in alerts if a["rule_id"] == "SOC-T1110"]
    if ssh_alerts:
        (REPORTS_DIR / "IR-2026-002-ssh-brute-force-compromise.md").write_text(
            render_incident_report_md(
                "IR-2026-002",
                "External SSH Brute Force Resulting in Account Compromise",
                ssh_alerts,
            ),
            encoding="utf-8",
        )

    hr_alerts = [a for a in alerts if a["host"] == "WKSTN-HR-03"]
    if hr_alerts:
        (REPORTS_DIR / "IR-2026-003-excel-mshta-execution.md").write_text(
            render_incident_report_md(
                "IR-2026-003",
                "Suspicious Excel-to-mshta Phishing Execution on HR Workstation",
                hr_alerts,
            ),
            encoding="utf-8",
        )

    print("[+] SOC Detection & Triage Pipeline complete!")
    print(f"    Events ingested     : {summary['total_events_ingested']} ({summary['benign_noise_events']} benign)")
    print(f"    Alerts triggered    : {summary['total_alerts']} (FP: {summary['false_positives']}, Precision: {summary['alert_precision_pct']}%)")
    print(f"    MITRE techniques    : {', '.join(summary['mitre_techniques_detected'])}")
    print(f"    Emails analyzed     : {summary['emails_analyzed']} ({summary['phishing_flagged']} flagged)")
    print(f"    Results JSON        : {OUTPUT_DIR / 'triage_results.json'}")
    print(f"    Incident reports    : {REPORTS_DIR}/")
    return payload


if __name__ == "__main__":
    run(allow_live_intel=False)
