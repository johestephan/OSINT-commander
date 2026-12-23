"""
3rd-Party Provider: Shodan Full REST API
Rich service banners, OS fingerprints, open ports, org, and CVEs.

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

from typing import Any, Dict, List
import httpx

from base_provider import BaseEnrichmentProvider
from models import extract_registrable_domain, is_public_ip

SHODAN_BASE = "https://api.shodan.io"


class ShodanApiProvider(BaseEnrichmentProvider):
    id = "shodan_api"
    name = "Shodan Full Host Intel"
    category = "third_party"
    supported_types = ["ip"]
    requires_api_key = True
    default_ttl = 3600

    async def enrich(
        self, observable: str, obs_type: str, config: Dict[str, Any], ctx: Dict[str, Any]
    ) -> Dict[str, Any]:
        api_key = str((config or {}).get("api_key", "")).strip()
        if not api_key:
            return self.skipped("Shodan API key not configured")
        if not is_public_ip(observable):
            return self.skipped(f"Skipping Shodan API for non-public IP {observable}")

        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.get(f"{SHODAN_BASE}/shodan/host/{observable}", params={"key": api_key})
                if resp.status_code == 401:
                    return self.error("Shodan API key invalid (HTTP 401)")
                if resp.status_code == 404:
                    return self.not_found(f"No Shodan host record found for {observable}")
                if resp.status_code != 200:
                    return self.error(f"Shodan API returned HTTP {resp.status_code}")
                j = resp.json()
        except Exception as exc:
            return self.error(f"Shodan request failed: {exc}")

        ports = sorted(j.get("ports") or [])
        vulns = sorted(j.get("vulns") or [])
        hostnames = j.get("hostnames") or []
        domains = j.get("domains") or []
        tags = j.get("tags") or []

        services = []
        for item in (j.get("data") or [])[:12]:
            services.append({
                "port": item.get("port"),
                "transport": item.get("transport"),
                "product": item.get("product"),
                "version": item.get("version"),
                "banner_excerpt": (item.get("data") or "")[:180].strip(),
            })

        discovered: List[Dict[str, Any]] = []
        seen = set()
        for dom in domains[:3] + hostnames[:3]:
            root = extract_registrable_domain(dom)
            if root and root not in seen:
                seen.add(root)
                discovered.append({
                    "value": root,
                    "type": "domain",
                    "relation": "SHODAN_DOMAIN",
                    "reason": f"Domain '{dom}' observed in Shodan host profile",
                })

        risk_signals: List[Dict[str, Any]] = []
        if vulns:
            risk_signals.append({
                "key": "shodan_api_vulns",
                "label": f"Shodan Verified Vulnerabilities ({len(vulns)} CVEs)",
                "score": min(40.0, 15.0 + len(vulns) * 3.0),
                "severity": "high" if len(vulns) >= 3 else "medium",
                "detail": f"Shodan reports CVEs: {', '.join(vulns[:6])}",
            })

        return self.ok(
            summary=f"Org: {j.get('org') or '?'} | Ports: {len(ports)} | CVEs: {len(vulns)}",
            data={
                "org": j.get("org"),
                "isp": j.get("isp"),
                "asn": j.get("asn"),
                "os": j.get("os"),
                "country_name": j.get("country_name"),
                "city": j.get("city"),
                "ports": ports,
                "vulns": vulns[:30],
                "tags": tags,
                "hostnames": hostnames[:15],
                "services": services,
                "last_update": j.get("last_update"),
                "gui_link": f"https://www.shodan.io/host/{observable}",
            },
            discovered=discovered,
            risk_signals=risk_signals,
        )

    async def test_connection(self, config: Dict[str, Any]) -> Dict[str, Any]:
        api_key = str((config or {}).get("api_key", "")).strip()
        if not api_key:
            return {"ok": False, "message": "Please enter a Shodan API key first."}
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.get(f"{SHODAN_BASE}/api-info", params={"key": api_key})
                if resp.status_code == 200:
                    info = resp.json()
                    plan = info.get("plan", "unknown")
                    credits = info.get("query_credits", 0)
                    return {"ok": True, "message": f"Shodan API verified (Plan: {plan}, Query Credits: {credits})."}
                if resp.status_code == 401:
                    return {"ok": False, "message": "Authentication failed (HTTP 401): Invalid Shodan API key."}
                return {"ok": False, "message": f"Unexpected HTTP {resp.status_code}"}
        except Exception as exc:
            return {"ok": False, "message": f"Connection failed: {exc}"}
