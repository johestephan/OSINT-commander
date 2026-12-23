"""
Sovereign Provider: Shodan InternetDB (100% Free, Keyless, Passive)
Returns open ports, hostnames, CPEs, tags, and known CVEs without touching the target.
Chains discovered hostnames to registrable domains!

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

from typing import Any, Dict, List
import httpx

from base_provider import BaseEnrichmentProvider
from models import extract_registrable_domain, is_public_ip

RISKY_PORTS = {21, 22, 23, 25, 445, 1433, 3306, 3389, 5900, 6379, 9200, 27017}


class ShodanInternetDBProvider(BaseEnrichmentProvider):
    id = "shodan_internetdb"
    name = "Shodan InternetDB"
    category = "sovereign"
    supported_types = ["ip"]
    requires_api_key = False
    default_ttl = 3600

    async def enrich(
        self, observable: str, obs_type: str, config: Dict[str, Any], ctx: Dict[str, Any]
    ) -> Dict[str, Any]:
        if not is_public_ip(observable):
            return self.skipped(f"Skipping Shodan InternetDB for non-public IP {observable}")

        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(f"https://internetdb.shodan.io/{observable}")
                if resp.status_code == 404:
                    return self.not_found(
                        f"No Shodan InternetDB exposure data for {observable}",
                        {"ports": [], "hostnames": [], "vulns": [], "tags": [], "cpes": []},
                    )
                if resp.status_code != 200:
                    return self.error(f"Shodan InternetDB returned HTTP {resp.status_code}")
                j = resp.json()
        except Exception as exc:
            return self.error(f"Shodan InternetDB lookup failed: {exc}")

        ports = sorted(j.get("ports") or [])
        hostnames = j.get("hostnames") or []
        vulns = j.get("vulns") or []
        tags = j.get("tags") or []
        cpes = j.get("cpes") or []

        discovered: List[Dict[str, Any]] = []
        seen_doms = set()
        for host in hostnames[:3]:
            root = extract_registrable_domain(host)
            if root and root not in seen_doms:
                seen_doms.add(root)
                discovered.append({
                    "value": root,
                    "type": "domain",
                    "relation": "PASSIVE_HOSTNAME",
                    "reason": f"Hostname '{host}' observed in Shodan InternetDB",
                })

        risk_signals: List[Dict[str, Any]] = []
        if vulns:
            pts = min(35.0, 12.0 + len(vulns) * 3.0)
            risk_signals.append({
                "key": "shodan_cves",
                "label": f"{len(vulns)} Known CVE(s) Detected (Shodan)",
                "score": pts,
                "severity": "high" if len(vulns) >= 3 else "medium",
                "detail": f"Shodan InternetDB lists {len(vulns)} CVEs: {', '.join(vulns[:6])}",
            })

        bad_tags = {"compromised", "malware", "c2", "botnet", "honeypot"}
        matched_tags = [t for t in tags if t.lower() in bad_tags]
        if matched_tags:
            risk_signals.append({
                "key": "shodan_threat_tags",
                "label": f"Shodan Threat Tag(s): {', '.join(matched_tags)}",
                "score": 30.0,
                "severity": "high",
                "detail": f"IP tagged as {', '.join(matched_tags)} in Shodan InternetDB.",
            })

        exposed_risky = [p for p in ports if p in RISKY_PORTS]
        if len(exposed_risky) >= 2:
            risk_signals.append({
                "key": "exposed_admin_ports",
                "label": f"Exposed Admin/DB Ports ({', '.join(map(str, exposed_risky[:5]))})",
                "score": 10.0,
                "severity": "low",
                "detail": f"Multiple sensitive service ports open: {exposed_risky}",
            })

        parts = [f"Ports: {', '.join(map(str, ports[:8])) or 'None'}"]
        if vulns:
            parts.append(f"CVEs: {len(vulns)}")
        if tags:
            parts.append(f"Tags: {', '.join(tags[:4])}")

        return self.ok(
            summary=" | ".join(parts),
            data={
                "ports": ports,
                "hostnames": hostnames,
                "vulns": vulns[:30],
                "vuln_count": len(vulns),
                "tags": tags,
                "cpes": cpes[:20],
            },
            discovered=discovered,
            risk_signals=risk_signals,
        )
