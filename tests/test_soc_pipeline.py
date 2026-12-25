"""Unit tests for the SOC Detection & Triage Lab pipeline."""

from __future__ import annotations

import unittest
from pathlib import Path

from automation.generate_sample_data import (
    EMAIL_DIR,
    build_ssh_auth_logs,
    build_sysmon_events,
    generate_all,
)
from automation.log_detector import (
    assign_alert_ids,
    decode_encoded_powershell,
    detect_ssh_brute_force,
    detect_sysmon_threats,
)
from automation.phishing_analyzer import analyze_eml


class TestSOCPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        generate_all()

    def test_ssh_brute_force_detects_compromise_and_ignores_typo(self) -> None:
        events = build_ssh_auth_logs()
        alerts = detect_ssh_brute_force(events)
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert["rule_id"], "SOC-T1110")
        self.assertEqual(alert["severity"], "CRITICAL")
        self.assertIn("203.0.113.45", alert["title"])
        self.assertEqual(alert["user"], "backup")
        self.assertEqual(alert["enrichment"][0]["verdict"], "malicious")
        self.assertEqual(alert["enrichment"][0]["reputation_score"], 92)

    def test_sysmon_detections_and_false_positive_exclusions(self) -> None:
        events = build_sysmon_events()
        alerts = assign_alert_ids(detect_sysmon_threats(events))

        rule_ids = {a["rule_id"] for a in alerts}
        self.assertIn("SOC-T1566.001", rule_ids)
        self.assertIn("SOC-T1059.001", rule_ids)
        self.assertIn("SOC-T1053.005", rule_ids)
        self.assertIn("SOC-T1547.001", rule_ids)
        self.assertIn("SOC-T1003.001", rule_ids)
        self.assertIn("SOC-T1003.001-COMSVCS", rule_ids)

        # Ensure Intune PowerShell and Defender LSASS benign candidates did NOT fire
        for alert in alerts:
            for lbl in alert.get("raw_labels", []):
                self.assertFalse(lbl.startswith("benign"), f"Unexpected FP alert on benign event: {alert}")

    def test_powershell_base64_decoding(self) -> None:
        events = build_sysmon_events()
        ps_event = next(e for e in events if e.get("label") == "attack_t1566_t1059")
        decoded = decode_encoded_powershell(ps_event["command_line"])
        self.assertIsNotNone(decoded)
        self.assertIn("cdn-update-check.example", decoded)

    def test_phishing_analyzer_flags_phish_and_passes_benign(self) -> None:
        phish = analyze_eml(Path(EMAIL_DIR) / "phish_urgent_account.eml", allow_live_intel=False)
        self.assertEqual(phish["verdict"], "MALICIOUS_PHISH")
        self.assertGreaterEqual(phish["risk_score"], 70)
        self.assertEqual(phish["authentication"]["spf"], "fail")
        self.assertEqual(phish["authentication"]["dmarc"], "fail")
        self.assertTrue(any(a["double_extension"] for a in phish["attachments"]))

        benign = analyze_eml(Path(EMAIL_DIR) / "benign_hr_reminder.eml", allow_live_intel=False)
        self.assertEqual(benign["verdict"], "BENIGN")
        self.assertLess(benign["risk_score"], 35)


if __name__ == "__main__":
    unittest.main()
