"""Threat intelligence enrichment helper.

Uses live VirusTotal / AbuseIPDB APIs when VIRUSTOTAL_API_KEY or
ABUSEIPDB_API_KEY are set in the environment, and falls back gracefully
to deterministic offline mock/heuristic reputation data for portfolio demos.
"""

from __future__ import annotations

import ipaddress
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

# Curated offline demo threat intel (RFC 5737 documentation IPs & .example domains)
OFFLINE_BAD_IPS: dict[str, dict[str, Any]] = {
    "203.0.113.45": {"score": 92, "label": "SSH Brute Force Scanner", "country": "TEST-NET-3"},
    "198.51.100.88": {"score": 96, "label": "Known C2 Staging Server", "country": "TEST-NET-2"},
    "192.0.2.77": {"score": 88, "label": "Credential Stuffing / Phishing Relay", "country": "TEST-NET-1"},
}

OFFLINE_BAD_DOMAINS: dict[str, dict[str, Any]] = {
    "paypa1-verify.example": {"score": 95, "label": "Credential Harvesting Phish"},
    "invoice-secure-portal.example": {"score": 89, "label": "Malware Dropper / Phish"},
    "cdn-update-check.example": {"score": 84, "label": "Suspicious Staging Domain"},
}

OFFLINE_BAD_HASHES: dict[str, dict[str, Any]] = {}


def is_private_ip(ip_str: str) -> bool:
    """Return True if ip_str is private, loopback, or reserved RFC1918."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False


def _http_get_json(url: str, headers: dict[str, str], timeout: int = 8) -> dict[str, Any] | None:
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError):
        return None


def enrich_ip(ip_str: str, allow_live: bool = True) -> dict[str, Any]:
    """Enrich an IPv4/IPv6 address with AbuseIPDB (optional) or offline intel."""
    offline = OFFLINE_BAD_IPS.get(ip_str)
    if offline:
        return {
            "indicator": ip_str,
            "type": "ip",
            "reputation_score": offline["score"],
            "verdict": "malicious",
            "source": "offline-threat-intel",
            "details": f"{offline['label']} ({offline['country']})",
        }

    if is_private_ip(ip_str):
        return {
            "indicator": ip_str,
            "type": "ip",
            "reputation_score": 0,
            "verdict": "internal",
            "source": "rfc1918-filter",
            "details": "Private/internal IP address",
        }

    abuse_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if allow_live and abuse_key:
        query = urllib.parse.urlencode({"ipAddress": ip_str, "maxAgeInDays": 90})
        data = _http_get_json(
            f"https://api.abuseipdb.com/api/v2/check?{query}",
            headers={"Key": abuse_key, "Accept": "application/json"},
        )
        if data and "data" in data:
            score = int(data["data"].get("abuseConfidenceScore", 0))
            verdict = "malicious" if score >= 70 else ("suspicious" if score >= 25 else "clean")
            return {
                "indicator": ip_str,
                "type": "ip",
                "reputation_score": score,
                "verdict": verdict,
                "source": "abuseipdb-live",
                "details": (
                    f"Country: {data['data'].get('countryCode', 'N/A')}, "
                    f"Reports: {data['data'].get('totalReports', 0)}, "
                    f"ISP: {data['data'].get('isp', 'N/A')}"
                ),
            }

    return {
        "indicator": ip_str,
        "type": "ip",
        "reputation_score": 5,
        "verdict": "unknown",
        "source": "offline-threat-intel",
        "details": "No match in offline threat feed (configure ABUSEIPDB_API_KEY for live lookup)",
    }


def enrich_domain(domain: str, allow_live: bool = True) -> dict[str, Any]:
    """Enrich a domain name using VirusTotal (optional) or offline intel."""
    norm = domain.lower().strip(".")
    vt_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if allow_live and vt_key and not norm.endswith(".example"):
        data = _http_get_json(
            f"https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(norm)}",
            headers={"x-apikey": vt_key, "Accept": "application/json"},
        )
        if data and "data" in data:
            stats = data["data"].get("attributes", {}).get("last_analysis_stats", {})
            mal = int(stats.get("malicious", 0))
            susp = int(stats.get("suspicious", 0))
            score = min(100, mal * 15 + susp * 5)
            verdict = "malicious" if mal >= 2 else ("suspicious" if (mal + susp) > 0 else "clean")
            return {
                "indicator": norm,
                "type": "domain",
                "reputation_score": score,
                "verdict": verdict,
                "source": "virustotal-live",
                "details": f"VT detections: {mal} malicious, {susp} suspicious",
            }

    offline = OFFLINE_BAD_DOMAINS.get(norm)
    if offline:
        return {
            "indicator": norm,
            "type": "domain",
            "reputation_score": offline["score"],
            "verdict": "malicious",
            "source": "offline-threat-intel",
            "details": offline["label"],
        }

    suspicious_tlds = (".zip", ".mov", ".tk", ".xyz", ".top", ".click")
    if norm.endswith(suspicious_tlds):
        return {
            "indicator": norm,
            "type": "domain",
            "reputation_score": 45,
            "verdict": "suspicious",
            "source": "heuristic-tld",
            "details": "Domain uses a high-abuse TLD commonly seen in phishing campaigns",
        }

    return {
        "indicator": norm,
        "type": "domain",
        "reputation_score": 0,
        "verdict": "clean",
        "source": "offline-threat-intel",
        "details": "No negative reputation found in offline feed",
    }


def enrich_hash(sha256: str, allow_live: bool = True) -> dict[str, Any]:
    """Enrich a SHA-256 hash using VirusTotal (optional) or offline intel."""
    norm = sha256.lower().strip()
    vt_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if allow_live and vt_key and len(norm) == 64:
        data = _http_get_json(
            f"https://www.virustotal.com/api/v3/files/{urllib.parse.quote(norm)}",
            headers={"x-apikey": vt_key, "Accept": "application/json"},
        )
        if data and "data" in data:
            stats = data["data"].get("attributes", {}).get("last_analysis_stats", {})
            mal = int(stats.get("malicious", 0))
            susp = int(stats.get("suspicious", 0))
            score = min(100, mal * 10 + susp * 5)
            verdict = "malicious" if mal >= 3 else ("suspicious" if (mal + susp) > 0 else "clean")
            return {
                "indicator": norm,
                "type": "sha256",
                "reputation_score": score,
                "verdict": verdict,
                "source": "virustotal-live",
                "details": f"VT detections: {mal} malicious, {susp} suspicious",
            }

    offline = OFFLINE_BAD_HASHES.get(norm)
    if offline:
        return {
            "indicator": norm,
            "type": "sha256",
            "reputation_score": offline["score"],
            "verdict": "malicious",
            "source": "offline-threat-intel",
            "details": offline["label"],
        }

    return {
        "indicator": norm,
        "type": "sha256",
        "reputation_score": 0,
        "verdict": "unknown",
        "source": "offline-threat-intel",
        "details": "Hash not seen in offline feed (configure VIRUSTOTAL_API_KEY for live lookup)",
    }
