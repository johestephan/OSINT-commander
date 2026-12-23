"""
Sovereign Provider: DNSBL & Tor Exit Node Radar
Inspired directly by HopTrace's sovereign keyless DNSBL engine.
Checks SpamCop, Spamhaus ZEN (or DQS), Barracuda Central, and Tor Project DNSEL.

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

import asyncio
import ipaddress
from typing import Any, Dict, List, Optional
from base_provider import BaseEnrichmentProvider
from models import is_public_ip
from net_config import resolve_records_sync


def _query_a_sync(host: str, net_cfg: Dict[str, Any]) -> Optional[str]:
    res = resolve_records_sync(host, "A", net_cfg)
    return res["records"][0] if res["records"] else None


def _reverse_ipv4(ip_str: str) -> Optional[str]:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.version == 4:
            return ".".join(reversed(ip_str.split(".")))
    except ValueError:
        pass
    return None


class DnsblTorProvider(BaseEnrichmentProvider):
    id = "dnsbl_tor"
    name = "DNSBL & Tor Exit Radar"
    category = "sovereign"
    supported_types = ["ip"]
    requires_api_key = False
    default_ttl = 900

    async def enrich(
        self, observable: str, obs_type: str, config: Dict[str, Any], ctx: Dict[str, Any]
    ) -> Dict[str, Any]:
        if not is_public_ip(observable):
            return self.skipped(f"Skipping DNSBL checks for non-public IP {observable}")

        rev = _reverse_ipv4(observable)
        if not rev:
            return self.skipped("DNSBL checks currently apply to public IPv4 addresses")

        net_cfg = ctx.get("network") or {}
        dqs_key = str((config or {}).get("spamhaus_dqs_key", "")).strip()
        spamhaus_zone = f"{rev}.{dqs_key}.zen.dq.spamhaus.net" if dqs_key else f"{rev}.zen.spamhaus.org"

        checks = {
            "spamcop": f"{rev}.bl.spamcop.net",
            "spamhaus_zen": spamhaus_zone,
            "barracuda": f"{rev}.b.barracudacentral.org",
            "tor_exit": f"{rev}.dnsel.torproject.org",
        }

        # Include any user-configured custom DNSBL zones
        for zone in (net_cfg.get("custom_dnsbl_zones") or []):
            clean_zone = str(zone).strip().lower().strip(".")
            if clean_zone and clean_zone not in ("bl.spamcop.net", "zen.spamhaus.org", "b.barracudacentral.org"):
                checks[clean_zone] = f"{rev}.{clean_zone}"

        responses = await asyncio.gather(
            *[asyncio.to_thread(_query_a_sync, host, net_cfg) for host in checks.values()]
        )

        results: Dict[str, Any] = {}
        listed_on: List[str] = []
        risk_signals: List[Dict[str, Any]] = []
        is_tor = False

        for name, code in zip(checks.keys(), responses):
            # Ignore Spamhaus public resolver error return codes (127.255.255.x)
            if name == "spamhaus_zen" and code and code.startswith("127.255."):
                results[name] = {
                    "listed": False,
                    "return_code": code,
                    "note": "Public DNS resolver rate-limited by Spamhaus (configure free DQS key for reliable results)",
                }
                continue

            if name == "tor_exit":
                listed = code == "127.0.0.2"
                is_tor = listed
                results[name] = {"listed": listed, "return_code": code}
                if listed:
                    listed_on.append("Tor Exit Node")
                    risk_signals.append({
                        "key": "tor_exit_node",
                        "label": "Active Tor Exit Node",
                        "score": 30.0,
                        "severity": "medium",
                        "detail": f"{observable} is listed by Tor Project DNSEL (127.0.0.2).",
                    })
            else:
                listed = bool(code and code.startswith("127.0.0."))
                results[name] = {"listed": listed, "return_code": code}
                if listed:
                    listed_on.append(name)
                    risk_signals.append({
                        "key": f"dnsbl_{name}",
                        "label": f"Listed on {name.replace('_', ' ').title()} DNSBL",
                        "score": 25.0,
                        "severity": "high",
                        "detail": f"{observable} matched blocklist {name} (code {code}).",
                    })

        if listed_on:
            summary = f"Listed on {len(listed_on)} feed(s): {', '.join(listed_on)}"
        else:
            summary = "Clean across SpamCop, Spamhaus, Barracuda, and Tor DNSEL"

        return self.ok(
            summary=summary,
            data={
                "listed_count": len(listed_on),
                "listed_feeds": listed_on,
                "is_tor_exit": is_tor,
                "checks": results,
            },
            risk_signals=risk_signals,
        )
