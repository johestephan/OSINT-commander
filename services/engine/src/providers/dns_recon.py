"""
Sovereign Provider: DNS & Email Auth Recon (IP PTR + Domain A/AAAA/MX/NS/TXT/SPF/DMARC/CAA)
Drives core tool chaining:
  - IP -> Reverse PTR -> Hostname & Registrable Domain (supports LAN PTR via Pi-hole when enabled)
  - Domain -> A records (Primary IPs), MX, SPF/DMARC & custom DNS sinkhole detection (Pi-hole/AdGuard)

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

import asyncio
import re
from typing import Any, Dict, List
import dns.reversename

from base_provider import BaseEnrichmentProvider
from models import extract_registrable_domain, is_public_ip
from net_config import resolve_records_sync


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
        net_cfg = ctx.get("network") or {}
        if obs_type == "ip":
            return await self._enrich_ip(observable, net_cfg)
        return await self._enrich_domain(observable, net_cfg)

    async def _enrich_ip(self, ip: str, net_cfg: Dict[str, Any]) -> Dict[str, Any]:
        allow_private_ptr = bool(net_cfg.get("allow_private_dns_ptr", False))
        if not is_public_ip(ip) and not allow_private_ptr:
            return self.skipped(
                f"Skipping PTR lookup for non-public IP {ip} (enable 'Allow Private LAN PTR' in Resolvers to query local Pi-hole)"
            )

        try:
            rev_name = str(dns.reversename.from_address(ip))
        except Exception as exc:
            return self.error(f"Invalid IP for reverse DNS: {exc}")

        qres = await asyncio.to_thread(resolve_records_sync, rev_name, "PTR", net_cfg)
        hostnames = [p.rstrip(".").lower() for p in qres["records"] if p]

        if not hostnames:
            return self.not_found(
                f"No PTR record found for {ip}",
                {
                    "reverse_name": rev_name,
                    "ptr": [],
                    "dns_servers_used": qres["servers_used"],
                    "fallback_used": qres["fallback_used"],
                },
            )

        discovered: List[Dict[str, Any]] = []
        seen_domains = set()

        if is_public_ip(ip):
            for host in hostnames[:2]:
                root_dom = extract_registrable_domain(host)
                if root_dom and root_dom not in seen_domains:
                    seen_domains.add(root_dom)
                    discovered.append({
                        "value": root_dom,
                        "type": "domain",
                        "relation": "PTR_DOMAIN",
                        "reason": f"Parent domain extracted from PTR '{host}'",
                    })

        return self.ok(
            summary=f"PTR: {', '.join(hostnames[:3])} (via {', '.join(qres['servers_used'][:2])})",
            data={
                "reverse_name": rev_name,
                "ptr": hostnames,
                "dns_servers_used": qres["servers_used"],
                "fallback_used": qres["fallback_used"],
            },
            discovered=discovered,
        )

    async def _enrich_domain(self, domain: str, net_cfg: Dict[str, Any]) -> Dict[str, Any]:
        record_types = ["A", "AAAA", "MX", "NS", "TXT", "CAA"]
        tasks = [asyncio.to_thread(resolve_records_sync, domain, rt, net_cfg) for rt in record_types]
        dmarc_task = asyncio.to_thread(resolve_records_sync, f"_dmarc.{domain}", "TXT", net_cfg)

        raw_results = await asyncio.gather(*tasks, dmarc_task)
        records = {rt: res["records"] for rt, res in zip(record_types, raw_results[:-1])}
        a_meta = raw_results[0]
        dmarc_txts = [t.strip('"') for t in raw_results[-1]["records"]]

        # Detect Pi-hole / AdGuard / DNS sinkhole blocking (0.0.0.0 or ::)
        has_custom_dns = bool(net_cfg.get("custom_dns_servers"))
        sinkholed = any(ip in ("0.0.0.0", "127.0.0.1") for ip in records["A"]) or any(
            ip in ("::", "::1") for ip in records["AAAA"]
        )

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
        for ip in records.get("A", [])[:2]:
            if is_public_ip(ip):
                discovered.append({
                    "value": ip,
                    "type": "ip",
                    "relation": "DNS_A",
                    "reason": f"A record resolved from {domain}",
                })

        risk_signals: List[Dict[str, Any]] = []
        if sinkholed and has_custom_dns:
            risk_signals.append({
                "key": "custom_dns_sinkholed",
                "label": "Blocked / Sinkholed by Custom DNS (Pi-hole / Blocklist)",
                "score": 25.0,
                "severity": "medium",
                "detail": f"Custom DNS server ({', '.join(a_meta['servers_used'])}) returned sinkhole IP ({', '.join(records['A'] or records['AAAA'])}) for {domain}.",
            })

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
            return self.not_found(
                f"No DNS records resolved for {domain} (via {', '.join(a_meta['servers_used'][:2])})",
                {
                    "records": records,
                    "email_auth": email_auth,
                    "dns_servers_used": a_meta["servers_used"],
                    "fallback_used": a_meta["fallback_used"],
                },
            )

        a_summary = f"A: {', '.join(records['A'][:3])}" if records["A"] else "No A"
        mx_summary = f"MX: {len(mx_parsed)}" if mx_parsed else "No MX"
        auth_summary = f"SPF:{'✓' if email_auth['has_spf'] else '✗'} DMARC:{email_auth['dmarc_policy']}"
        sinkhole_tag = " | 🛑 SINKHOLED (Pi-hole/DNS)" if sinkholed and has_custom_dns else ""

        return self.ok(
            summary=f"{a_summary} | {mx_summary} | {auth_summary}{sinkhole_tag}",
            data={
                "a": records["A"],
                "aaaa": records["AAAA"],
                "mx": mx_parsed,
                "ns": ns_clean,
                "txt": txt_clean[:12],
                "caa": records["CAA"],
                "email_auth": email_auth,
                "dns_servers_used": a_meta["servers_used"],
                "fallback_used": a_meta["fallback_used"],
                "sinkholed_by_dns": sinkholed,
            },
            discovered=discovered,
            risk_signals=risk_signals,
        )
