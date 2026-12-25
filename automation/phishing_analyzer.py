"""Phishing .eml Email Analyzer & Automated L1 Triage Tool.

Extracts headers, checks SPF/DKIM/DMARC, detects From vs Reply-To mismatches,
flags urgency/credential-harvesting keywords, extracts URLs/IPs/attachments
with SHA-256 hashes, enriches IOCs, and produces a risk score + verdict.
"""

from __future__ import annotations

import email
import hashlib
import re
from email import policy
from email.utils import parseaddr
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from automation.enrich import enrich_domain, enrich_hash, enrich_ip

URL_REGEX = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URGENCY_KEYWORDS = [
    "urgent",
    "suspended",
    "verify immediately",
    "verify your password",
    "within 24 hours",
    "account locked",
    "permanent termination",
    "wire transfer",
    "unusual login",
    "action required",
]
SUSPICIOUS_EXTS = (".docm", ".xlsm", ".js", ".vbs", ".ps1", ".exe", ".scr", ".hta", ".bat", ".zip", ".iso")


def _extract_domain_from_addr(addr_header: str) -> str:
    _, email_addr = parseaddr(addr_header or "")
    if "@" in email_addr:
        return email_addr.split("@", 1)[1].lower().strip()
    return ""


def _parse_auth_results(header_val: str) -> dict[str, str]:
    lower = (header_val or "").lower()
    results: dict[str, str] = {}
    for proto in ("spf", "dkim", "dmarc"):
        match = re.search(rf"\b{proto}=(pass|fail|softfail|none|neutral|temperror|permerror)\b", lower)
        results[proto] = match.group(1) if match else "missing"
    return results


def _has_double_extension(filename: str) -> bool:
    parts = filename.lower().split(".")
    return len(parts) >= 3 and f".{parts[-1]}" in SUSPICIOUS_EXTS


def analyze_eml(eml_path: Path | str, allow_live_intel: bool = True) -> dict[str, Any]:
    """Analyze a single .eml file and return a structured triage report."""
    path = Path(eml_path)
    raw_bytes = path.read_bytes()
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)

    from_hdr = str(msg.get("From", ""))
    reply_to_hdr = str(msg.get("Reply-To", ""))
    subject = str(msg.get("Subject", ""))
    to_hdr = str(msg.get("To", ""))
    date_hdr = str(msg.get("Date", ""))
    auth_hdr = str(msg.get("Authentication-Results", ""))
    received_hdrs = [str(v) for v in msg.get_all("Received", [])]

    from_domain = _extract_domain_from_addr(from_hdr)
    reply_domain = _extract_domain_from_addr(reply_to_hdr)
    auth = _parse_auth_results(auth_hdr)

    # Extract text body
    body_parts: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_disposition() == "attachment":
                continue
            if part.get_content_type() in ("text/plain", "text/html"):
                try:
                    body_parts.append(part.get_content())
                except Exception:
                    payload = part.get_payload(decode=True) or b""
                    body_parts.append(payload.decode("utf-8", errors="ignore"))
    else:
        try:
            body_parts.append(msg.get_content())
        except Exception:
            payload = msg.get_payload(decode=True) or b""
            body_parts.append(payload.decode("utf-8", errors="ignore"))

    body_text = "\n".join(str(p) for p in body_parts)
    combined_text = f"{subject}\n{body_text}".lower()

    # IOC extraction
    urls = sorted(set(URL_REGEX.findall(body_text)))
    url_domains = sorted({urlparse(u).hostname.lower() for u in urls if urlparse(u).hostname})
    raw_ips = set()
    for hdr in received_hdrs:
        raw_ips.update(IP_REGEX.findall(hdr))
    raw_ips.update(IP_REGEX.findall(body_text))
    ips = sorted(raw_ips)

    attachments: list[dict[str, Any]] = []
    for part in msg.iter_attachments():
        fname = part.get_filename() or "unnamed_attachment"
        data = part.get_payload(decode=True) or b""
        sha256 = hashlib.sha256(data).hexdigest()
        lower_name = fname.lower()
        suspicious_ext = lower_name.endswith(SUSPICIOUS_EXTS)
        double_ext = _has_double_extension(fname)
        attachments.append(
            {
                "filename": fname,
                "size_bytes": len(data),
                "sha256": sha256,
                "suspicious_extension": suspicious_ext,
                "double_extension": double_ext,
                "enrichment": enrich_hash(sha256, allow_live=allow_live_intel),
            }
        )

    # Enrich domains and IPs
    domain_intel = [enrich_domain(d, allow_live=allow_live_intel) for d in sorted(set(url_domains + ([from_domain] if from_domain else [])))]
    ip_intel = [enrich_ip(ip, allow_live=allow_live_intel) for ip in ips if not enrich_ip(ip, allow_live=False)["verdict"] == "internal"]

    # Heuristic risk scoring (0-100)
    score = 0
    findings: list[str] = []

    for proto, status in auth.items():
        if status in ("fail", "softfail"):
            score += 15
            findings.append(f"{proto.upper()} check returned '{status}'")

    if reply_domain and from_domain and reply_domain != from_domain:
        score += 15
        findings.append(f"From/Reply-To domain mismatch ({from_domain} != {reply_domain})")

    matched_keywords = [kw for kw in URGENCY_KEYWORDS if kw in combined_text]
    if matched_keywords:
        pts = min(20, len(matched_keywords) * 5)
        score += pts
        findings.append(f"Phishing urgency/lure keywords detected: {', '.join(matched_keywords)}")

    # Brand lookalike digit substitution check (e.g., paypa1-verify.example)
    if from_domain and re.search(r"[a-z]+[0-9]+[a-z0-9-]*\.", from_domain):
        score += 15
        findings.append(f"Possible lookalike/typosquat sender domain: {from_domain}")

    for att in attachments:
        if att["double_extension"]:
            score += 25
            findings.append(f"Double-extension macro/executable attachment: {att['filename']}")
        elif att["suspicious_extension"]:
            score += 15
            findings.append(f"Suspicious attachment file extension: {att['filename']}")

    if any(d["verdict"] == "malicious" for d in domain_intel):
        score += 25
        bad_doms = [d["indicator"] for d in domain_intel if d["verdict"] == "malicious"]
        findings.append(f"Malicious domain(s) in threat intel: {', '.join(bad_doms)}")

    if any(i["verdict"] == "malicious" for i in ip_intel):
        score += 20
        bad_ips = [i["indicator"] for i in ip_intel if i["verdict"] == "malicious"]
        findings.append(f"Malicious sender/relay IP(s) in threat intel: {', '.join(bad_ips)}")

    score = min(100, score)
    if score >= 70:
        verdict = "MALICIOUS_PHISH"
        recommended_action = "Quarantine email, block sender/domains, purge from all mailboxes, check user clicks & endpoint logs (PB-005)."
    elif score >= 35:
        verdict = "SUSPICIOUS"
        recommended_action = "Hold in quarantine for L2 review; detonate URLs/attachments in sandbox."
    else:
        verdict = "BENIGN"
        recommended_action = "No action required; log for baseline."

    return {
        "file": path.name,
        "from": from_hdr,
        "reply_to": reply_to_hdr,
        "to": to_hdr,
        "subject": subject,
        "date": date_hdr,
        "authentication": auth,
        "urls": urls,
        "ips": ips,
        "attachments": attachments,
        "domain_intel": domain_intel,
        "ip_intel": ip_intel,
        "findings": findings,
        "risk_score": score,
        "verdict": verdict,
        "recommended_action": recommended_action,
        "mitre_techniques": ["T1566.001", "T1566.002"] if verdict != "BENIGN" else [],
    }
