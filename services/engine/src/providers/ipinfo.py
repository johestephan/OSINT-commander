"""
3rd-Party Provider: IPinfo.io Enrichment
High-accuracy GeoIP, ASN/Company ownership, hostname, and privacy flags (VPN/Proxy/Tor/Hosting).

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

from typing import Any, Dict, List
import httpx

from base_provider import BaseEnrichmentProvider
from models import extract_registrable_domain, is_public_ip

IPINFO_BASE = "https://ipinfo.io"


class IPinfoProvider(BaseEnrichmentProvider):
    id = "ipinfo"
    name = "IPinfo.io Enrichment"
    category = "third_party"
    supported_types = ["ip"]
    requires_api_key = True
    default_ttl = 3600

    async def enrich(
        self, observable: str, obs_type: str, config: Dict[str, Any], ctx: Dict[str, Any]
    ) -> Dict[str, Any]:
        token = str((config or {}).get("api_key", "")).strip()
        if not token:
            return self.skipped("IPinfo access token not configured")
        if not is_public_ip(observable):
            return self.skipped(f"Skipping IPinfo for non-public IP {observable}")

        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.get(
                    f"{IPINFO_BASE}/{observable}/json",
                    params={"token": token},
                )
                if resp.status_code in (401, 403):
                    return self.error(f"IPinfo token rejected (HTTP {resp.status_code})")
                if resp.status_code != 200:
                    return self.error(f"IPinfo returned HTTP {resp.status_code}")
                j = resp.json()
        except Exception as exc:
            return self.error(f"IPinfo lookup failed: {exc}")

        discovered: List[Dict[str, Any]] = []
        hostname = j.get("hostname")
        if hostname:
            root = extract_registrable_domain(hostname)
            if root:
                discovered.append({
                    "value": root,
                    "type": "domain",
                    "relation": "IPINFO_HOSTNAME",
                    "reason": f"Hostname '{hostname}' returned by IPinfo",
                })

        privacy = j.get("privacy") or {}
        risk_signals: List[Dict[str, Any]] = []
        if privacy.get("tor"):
            risk_signals.append({
                "key": "ipinfo_tor",
                "label": "IPinfo Privacy: Tor Network",
                "score": 25.0,
                "severity": "medium",
                "detail": f"IPinfo flags {observable} as Tor infrastructure.",
            })
        elif privacy.get("vpn") or privacy.get("proxy"):
            kind = "VPN" if privacy.get("vpn") else "Proxy"
            risk_signals.append({
                "key": "ipinfo_anonymizer",
                "label": f"IPinfo Privacy: {kind} Exit",
                "score": 12.0,
                "severity": "low",
                "detail": f"IPinfo identifies {observable} as a {kind} service.",
            })

        loc_str = ", ".join(p for p in [j.get("city"), j.get("region"), j.get("country")] if p)
        summary = f"{j.get('org') or 'Unknown Org'} — {loc_str or 'Unknown Location'}"
        return self.ok(
            summary=summary,
            data={
                "hostname": hostname,
                "city": j.get("city"),
                "region": j.get("region"),
                "country": j.get("country"),
                "loc": j.get("loc"),
                "org": j.get("org"),
                "timezone": j.get("timezone"),
                "anycast": j.get("anycast"),
                "privacy": privacy or None,
                "company": j.get("company"),
            },
            discovered=discovered,
            risk_signals=risk_signals,
        )

    async def test_connection(self, config: Dict[str, Any]) -> Dict[str, Any]:
        token = str((config or {}).get("api_key", "")).strip()
        if not token:
            return {"ok": False, "message": "Please enter an IPinfo access token first."}
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.get(f"{IPINFO_BASE}/8.8.8.8/json", params={"token": token})
                if resp.status_code == 200:
                    return {"ok": True, "message": "IPinfo.io token verified successfully!"}
                return {"ok": False, "message": f"IPinfo authentication failed (HTTP {resp.status_code})."}
        except Exception as exc:
            return {"ok": False, "message": f"Connection failed: {exc}"}
