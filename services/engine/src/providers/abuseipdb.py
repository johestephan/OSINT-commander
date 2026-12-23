"""
3rd-Party Provider: AbuseIPDB API v2
Crowd-sourced IP abuse confidence scoring, report volume, and usage categorization.

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

from typing import Any, Dict, List
import httpx

from base_provider import BaseEnrichmentProvider
from models import extract_registrable_domain, is_public_ip

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


class AbuseIPDBProvider(BaseEnrichmentProvider):
    id = "abuseipdb"
    name = "AbuseIPDB Reputation"
    category = "third_party"
    supported_types = ["ip"]
    requires_api_key = True
    default_ttl = 3600

    async def enrich(
        self, observable: str, obs_type: str, config: Dict[str, Any], ctx: Dict[str, Any]
    ) -> Dict[str, Any]:
        api_key = str((config or {}).get("api_key", "")).strip()
        if not api_key:
            return self.skipped("AbuseIPDB API key not configured")
        if not is_public_ip(observable):
            return self.skipped(f"Skipping AbuseIPDB for non-public IP {observable}")

        max_age = int((config or {}).get("max_age_days") or 90)
        try:
            async with httpx.AsyncClient(timeout=7.0) as client:
                resp = await client.get(
                    ABUSEIPDB_URL,
                    params={"ipAddress": observable, "maxAgeInDays": max_age, "verbose": "true"},
                    headers={"Key": api_key, "Accept": "application/json"},
                )
                if resp.status_code == 401:
                    return self.error("AbuseIPDB API key is invalid (HTTP 401)")
                if resp.status_code == 429:
                    return self.error("AbuseIPDB daily quota exceeded (HTTP 429)")
                if resp.status_code != 200:
                    return self.error(f"AbuseIPDB returned HTTP {resp.status_code}")
                d = (resp.json() or {}).get("data") or {}
        except Exception as exc:
            return self.error(f"AbuseIPDB lookup failed: {exc}")

        confidence = int(d.get("abuseConfidenceScore") or 0)
        total_reports = int(d.get("totalReports") or 0)
        distinct_users = int(d.get("numDistinctUsers") or 0)
        is_tor = bool(d.get("isTor"))
        domain = d.get("domain")

        discovered: List[Dict[str, Any]] = []
        if domain:
            root = extract_registrable_domain(domain)
            if root:
                discovered.append({
                    "value": root,
                    "type": "domain",
                    "relation": "ABUSEIPDB_DOMAIN",
                    "reason": f"Domain '{domain}' associated with {observable} in AbuseIPDB",
                })

        risk_signals: List[Dict[str, Any]] = []
        if confidence >= 75:
            risk_signals.append({
                "key": "abuseipdb_high",
                "label": f"AbuseIPDB Confidence: {confidence}% ({total_reports} reports)",
                "score": 50.0,
                "severity": "critical" if confidence >= 90 else "high",
                "detail": f"AbuseIPDB reports {confidence}% abuse confidence from {distinct_users} reporter(s).",
            })
        elif confidence >= 25:
            risk_signals.append({
                "key": "abuseipdb_medium",
                "label": f"AbuseIPDB Confidence: {confidence}% ({total_reports} reports)",
                "score": round(confidence * 0.4, 1),
                "severity": "medium",
                "detail": f"Moderate abuse history: {total_reports} report(s) over {max_age} days.",
            })

        return self.ok(
            summary=f"Abuse Confidence: {confidence}% | {total_reports} reports ({d.get('usageType') or d.get('isp') or 'Unknown ISP'})",
            data={
                "abuse_confidence_score": confidence,
                "total_reports": total_reports,
                "num_distinct_users": distinct_users,
                "is_whitelisted": d.get("isWhitelisted"),
                "is_tor": is_tor,
                "country_code": d.get("countryCode"),
                "usage_type": d.get("usageType"),
                "isp": d.get("isp"),
                "domain": domain,
                "hostnames": (d.get("hostnames") or [])[:10],
                "last_reported_at": d.get("lastReportedAt"),
                "gui_link": f"https://www.abuseipdb.com/check/{observable}",
            },
            discovered=discovered,
            risk_signals=risk_signals,
        )

    async def test_connection(self, config: Dict[str, Any]) -> Dict[str, Any]:
        api_key = str((config or {}).get("api_key", "")).strip()
        if not api_key:
            return {"ok": False, "message": "Please enter an AbuseIPDB API key first."}
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.get(
                    ABUSEIPDB_URL,
                    params={"ipAddress": "8.8.8.8", "maxAgeInDays": 30},
                    headers={"Key": api_key, "Accept": "application/json"},
                )
                if resp.status_code == 200:
                    return {"ok": True, "message": "AbuseIPDB API v2 key verified successfully!"}
                if resp.status_code == 401:
                    return {"ok": False, "message": "Authentication failed (HTTP 401): Invalid API key."}
                return {"ok": False, "message": f"Unexpected HTTP {resp.status_code}"}
        except Exception as exc:
            return {"ok": False, "message": f"Connection failed: {exc}"}
