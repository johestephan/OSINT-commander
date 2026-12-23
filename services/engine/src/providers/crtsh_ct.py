"""
Sovereign Provider: Certificate Transparency Passive Recon (crt.sh)
Discovers subdomains and certificate issuance history passively.

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

from typing import Any, Dict, List
import httpx

from base_provider import BaseEnrichmentProvider


class CrtShProvider(BaseEnrichmentProvider):
    id = "crtsh_ct"
    name = "Certificate Transparency (crt.sh)"
    category = "sovereign"
    supported_types = ["domain"]
    requires_api_key = False
    default_ttl = 3600

    async def enrich(
        self, observable: str, obs_type: str, config: Dict[str, Any], ctx: Dict[str, Any]
    ) -> Dict[str, Any]:
        # Only run crt.sh at depth 0 to avoid hammering crt.sh on chained parent domains
        if ctx.get("depth", 0) > 0:
            return self.skipped("Skipped crt.sh on deep chained node to keep queries fast")

        try:
            async with httpx.AsyncClient(timeout=7.5) as client:
                resp = await client.get(
                    f"https://crt.sh/?q=%25.{observable}&output=json",
                    headers={"User-Agent": "OSINT-Commander/1.0"},
                )
                if resp.status_code != 200:
                    return self.not_found(f"crt.sh returned HTTP {resp.status_code}")
                rows = resp.json()
        except Exception as exc:
            return self.not_found(f"crt.sh query unavailable ({type(exc).__name__})")

        if not isinstance(rows, list) or not rows:
            return self.not_found(f"No Certificate Transparency logs found for {observable}")

        subdomains = set()
        issuers = set()
        for row in rows[:250]:
            name_val = row.get("name_value") or ""
            for line in name_val.splitlines():
                clean = line.strip().lower().lstrip("*.")
                if clean and clean.endswith(observable) and "@" not in clean:
                    subdomains.add(clean)
            issuer = row.get("issuer_name") or ""
            if "O=" in issuer:
                for part in issuer.split(","):
                    if part.strip().startswith("O="):
                        issuers.add(part.strip()[2:])

        sorted_subs: List[str] = sorted(subdomains)[:40]
        return self.ok(
            summary=f"Found {len(subdomains)} unique subdomain(s) across {len(rows)} CT log entries",
            data={
                "total_certs_sampled": len(rows),
                "unique_subdomains_count": len(subdomains),
                "subdomains": sorted_subs,
                "issuers": sorted(list(issuers))[:10],
            },
        )
