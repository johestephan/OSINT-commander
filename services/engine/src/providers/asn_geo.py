"""
Sovereign Provider: BGP ASN (Team Cymru DNS) & GeoIP Intelligence
Keyless, reliable IP routing and geolocation enrichment.

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

import asyncio
import ipaddress
from typing import Any, Dict
import dns.resolver
import httpx

from base_provider import BaseEnrichmentProvider
from models import is_public_ip


def _cymru_asn_sync(ip_str: str) -> Dict[str, Any]:
    """Queries Team Cymru's free DNS-based IP-to-ASN mapping."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3.0
    resolver.lifetime = 3.0
    out: Dict[str, Any] = {}
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.version == 4:
            rev = ".".join(reversed(ip_str.split(".")))
            q = f"{rev}.origin.asn.cymru.com"
        else:
            nibbles = ".".join(reversed(ip_obj.exploded.replace(":", "")))
            q = f"{nibbles}.origin6.asn.cymru.com"

        answers = resolver.resolve(q, "TXT")
        txt = str(answers[0]).strip('"')
        # Format: "15169 | 8.8.8.0/24 | US | arin | 2023-12-28"
        parts = [p.strip() for p in txt.split("|")]
        if len(parts) >= 4:
            asn_num = parts[0].split()[0]
            out["asn"] = f"AS{asn_num}"
            out["bgp_prefix"] = parts[1]
            out["country_code"] = parts[2]
            out["rir"] = parts[3].upper()
            if len(parts) >= 5 and parts[4]:
                out["allocated_date"] = parts[4]

            # Look up AS description
            try:
                as_ans = resolver.resolve(f"AS{asn_num}.asn.cymru.com", "TXT")
                as_txt = str(as_ans[0]).strip('"')
                as_parts = [p.strip() for p in as_txt.split("|")]
                if len(as_parts) >= 5:
                    out["asn_org"] = as_parts[4]
            except Exception:
                pass
    except Exception:
        pass
    return out


class AsnGeoProvider(BaseEnrichmentProvider):
    id = "asn_geo"
    name = "BGP ASN & GeoIP Intel"
    category = "sovereign"
    supported_types = ["ip"]
    requires_api_key = False
    default_ttl = 3600

    async def enrich(
        self, observable: str, obs_type: str, config: Dict[str, Any], ctx: Dict[str, Any]
    ) -> Dict[str, Any]:
        if not is_public_ip(observable):
            return self.skipped(f"Non-public IP {observable} has no public BGP/GeoIP route")

        cymru_task = asyncio.to_thread(_cymru_asn_sync, observable)
        geo_task = self._fetch_geo(observable)
        cymru, geo = await asyncio.gather(cymru_task, geo_task)

        merged: Dict[str, Any] = {}
        merged.update(geo)
        # Prefer Team Cymru for authoritative BGP prefix / ASN / RIR
        for k, v in cymru.items():
            if v:
                merged[k] = v

        if not merged:
            return self.not_found(f"Could not resolve ASN or GeoIP for {observable}")

        asn = merged.get("asn", "AS?")
        org = merged.get("asn_org") or merged.get("isp") or merged.get("org") or "Unknown Org"
        loc = ", ".join(p for p in [merged.get("city"), merged.get("country_code")] if p)
        summary = f"{asn} {org}" + (f" — {loc}" if loc else "")

        return self.ok(summary=summary, data=merged)

    async def _fetch_geo(self, ip: str) -> Dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=4.5) as client:
                resp = await client.get(f"https://ipwho.is/{ip}")
                if resp.status_code == 200:
                    j = resp.json()
                    if j.get("success"):
                        conn = j.get("connection") or {}
                        return {
                            "country": j.get("country"),
                            "country_code": j.get("country_code"),
                            "region": j.get("region"),
                            "city": j.get("city"),
                            "latitude": j.get("latitude"),
                            "longitude": j.get("longitude"),
                            "timezone": (j.get("timezone") or {}).get("id"),
                            "asn": f"AS{conn['asn']}" if conn.get("asn") else None,
                            "asn_org": conn.get("org") or conn.get("isp"),
                            "isp": conn.get("isp"),
                            "connection_domain": conn.get("domain"),
                        }
        except Exception:
            pass
        return {}
