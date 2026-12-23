"""
Sovereign Provider: DNS & Email Auth Recon (IP PTR + Domain A/AAAA/MX/NS/TXT/SPF/DMARC/CAA)
Drives core tool chaining:
  - IP -> Reverse PTR -> Hostname & Registrable Domain
  - Domain -> A records (Primary IPs) & MX mail servers

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

import asyncio
import re
from typing import Any, Dict, List
import dns.resolver
import dns.reversename

from base_provider import BaseEnrichmentProvider
from models import extract_registrable_domain, is_public_ip


def _resolve_sync(name: str, rdtype: str, timeout: float = 3.5) -> List[str]:
    def _query(nameservers=None) -> List[str]:
        resolver = dns.resolver.Resolver()
        resolver.timeout = timeout
        resolver.lifetime = timeout
        resolver.use_edns(0, 0, 4096)
        if nameservers:
            resolver.nameservers = nameservers
        answers = resolver.resolve(name, rdtype)
        if rdtype == "TXT":
            out = []
            for r in answers:
                if hasattr(r, "strings"):
                    out.append("".join(s.decode("utf-8", errors="replace") for s in r.strings))
                else:
                    out.append(str(r).strip('"'))
            return out
        return [str(r).strip() for r in answers]

    try:
        return _query()
    except (dns.resolver.NoNameservers, dns.resolver.LifetimeTimeout):
        # Fallback to public DNS if rootless Podman aardvark-dns refuses TCP/large TXT
        try:
            return _query(["1.1.1.1", "8.8.8.8"])
        except Exception:
            return []
    except Exception:
        return []


class DnsReconProvider(BaseEnrichmentProvider):
    id = "dns_recon"
    name = "DNS & Email Auth Recon"
    category = "sovereign"
    supported_types = ["ip", "domain"]
    requires_api_key = False
    default_ttl = 900

    async def enrich(
        self, observable: str, obs_type: str, config: Dict[str, Any], ctx: Dict[str, Any]
    ) -> Dict[str, Any]:
        if obs_type == "ip":
            return await self._enrich_ip(observable)
        return await self._enrich_domain(observable)

    async def _enrich_ip(self, ip: str) -> Dict[str, Any]:
        if not is_public_ip(ip):
            return self.skipped(f"Skipping PTR lookup for non-public IP {ip}")

        try:
            rev_name = str(dns.reversename.from_address(ip))
        except Exception as exc:
            return self.error(f"Invalid IP for reverse DNS: {exc}")

        ptrs = await asyncio.to_thread(_resolve_sync, rev_name, "PTR")
        hostnames = [p.rstrip(".").lower() for p in ptrs if p]

        if not hostnames:
            return self.not_found(f"No PTR record found for {ip}", {"reverse_name": rev_name, "ptr": []})

        discovered: List[Dict[str, Any]] = []
        seen_domains = set()

        for host in hostnames[:2]:
            root_dom = extract_registrable_domain(host)
            # Chain to the registrable domain (and hostname if distinct & meaningful)
            if root_dom and root_dom not in seen_domains:
                seen_domains.add(root_dom)
                discovered.append({
                    "value": root_dom,
                    "type": "domain",
                    "relation": "PTR_DOMAIN",
                    "reason": f"Parent domain extracted from PTR '{host}'",
                })

        return self.ok(
            summary=f"PTR: {', '.join(hostnames[:3])}",
            data={"reverse_name": rev_name, "ptr": hostnames},
            discovered=discovered,
        )

    async def _enrich_domain(self, domain: str) -> Dict[str, Any]:
        record_types = ["A", "AAAA", "MX", "NS", "TXT", "CAA"]
        tasks = [asyncio.to_thread(_resolve_sync, domain, rt) for rt in record_types]
        dmarc_task = asyncio.to_thread(_resolve_sync, f"_dmarc.{domain}", "TXT")

        results = await asyncio.gather(*tasks, dmarc_task)
        records = dict(zip(record_types, results[:-1]))
        dmarc_txts = [t.strip('"') for t in results[-1]]

        # Clean TXT records and extract SPF
        txt_clean = [t.strip('"').replace('" "', "") for t in records.get("TXT", [])]
        spf_records = [t for t in txt_clean if t.lower().startswith("v=spf1")]
        dmarc_records = [t for t in dmarc_txts if t.lower().startswith("v=dmarc1")]

        # Parse MX records
        mx_parsed = []
        for raw_mx in records.get("MX", []):
            parts = raw_mx.split()
            if len(parts) == 2:
                mx_parsed.append({"priority": int(parts[0]), "host": parts[1].rstrip(".").lower()})
        mx_parsed.sort(key=lambda x: x["priority"])

        ns_clean = [n.rstrip(".").lower() for n in records.get("NS", [])]

        # Email auth posture evaluation
        dmarc_policy = "none"
        if dmarc_records:
            m_pol = re.search(r"(?:^|;\s*)p=(reject|quarantine|none)\b", dmarc_records[0], re.IGNORECASE)
            if m_pol:
                dmarc_policy = m_pol.group(1).lower()

        email_auth = {
            "has_spf": len(spf_records) > 0,
            "spf": spf_records[0] if spf_records else None,
            "has_dmarc": len(dmarc_records) > 0,
            "dmarc": dmarc_records[0] if dmarc_records else None,
            "dmarc_policy": dmarc_policy if dmarc_records else "missing",
        }

        discovered: List[Dict[str, Any]] = []
        # Chain up to 2 resolved IPv4 addresses into IP enrichment (WHOIS, ASN, DNSBL, Shodan!)
        for ip in records.get("A", [])[:2]:
            if is_public_ip(ip):
                discovered.append({
                    "value": ip,
                    "type": "ip",
                    "relation": "DNS_A",
                    "reason": f"A record resolved from {domain}",
                })

        risk_signals: List[Dict[str, Any]] = []
        if mx_parsed and not email_auth["has_dmarc"] and not email_auth["has_spf"]:
            risk_signals.append({
                "key": "missing_email_auth",
                "label": "No SPF or DMARC on Mail-Enabled Domain",
                "score": 8.0,
                "severity": "low",
                "detail": f"Domain {domain} publishes MX records but lacks both SPF and DMARC policies.",
            })

        total_recs = sum(len(v) for v in records.values())
        if total_recs == 0:
            return self.not_found(f"No DNS records resolved for {domain}", {"records": records, "email_auth": email_auth})

        a_summary = f"A: {', '.join(records['A'][:3])}" if records["A"] else "No A"
        mx_summary = f"MX: {len(mx_parsed)}" if mx_parsed else "No MX"
        auth_summary = f"SPF:{'✓' if email_auth['has_spf'] else '✗'} DMARC:{email_auth['dmarc_policy']}"

        return self.ok(
            summary=f"{a_summary} | {mx_summary} | {auth_summary}",
            data={
                "a": records["A"],
                "aaaa": records["AAAA"],
                "mx": mx_parsed,
                "ns": ns_clean,
                "txt": txt_clean[:12],
                "caa": records["CAA"],
                "email_auth": email_auth,
            },
            discovered=discovered,
            risk_signals=risk_signals,
        )
