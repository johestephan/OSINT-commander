"""
3rd-Party Provider: AlienVault OTX (Open Threat Exchange)
Queries threat pulses, tags, and adversary references for IPs, Domains, and Hashes.

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

from typing import Any, Dict, List
import httpx

from base_provider import BaseEnrichmentProvider
from models import is_public_ip

OTX_BASE = "https://otx.alienvault.com/api/v1"


class AlienVaultOTXProvider(BaseEnrichmentProvider):
    id = "otx"
    name = "AlienVault OTX"
    category = "third_party"
    supported_types = ["ip", "domain", "hash"]
    requires_api_key = True
    default_ttl = 3600

    async def enrich(
        self, observable: str, obs_type: str, config: Dict[str, Any], ctx: Dict[str, Any]
    ) -> Dict[str, Any]:
        api_key = str((config or {}).get("api_key", "")).strip()
        if not api_key:
            return self.skipped("AlienVault OTX API key not configured")
        if obs_type == "ip" and not is_public_ip(observable):
            return self.skipped(f"Skipping OTX for non-public IP {observable}")

        section_map = {
            "ip": f"IPv4/{observable}/general" if ":" not in observable else f"IPv6/{observable}/general",
            "domain": f"domain/{observable}/general",
            "hash": f"file/{observable}/general",
        }
        url = f"{OTX_BASE}/indicators/{section_map[obs_type]}"

        try:
            async with httpx.AsyncClient(timeout=7.5) as client:
                resp = await client.get(url, headers={"X-OTX-API-KEY": api_key})
                if resp.status_code == 403:
                    return self.error("AlienVault OTX API key invalid (HTTP 403)")
                if resp.status_code == 404:
                    return self.not_found(f"No OTX data for {observable}")
                if resp.status_code != 200:
                    return self.error(f"OTX returned HTTP {resp.status_code}")
                j = resp.json()
        except Exception as exc:
            return self.error(f"OTX request failed: {exc}")

        pulse_info = j.get("pulse_info") or {}
        pulse_count = int(pulse_info.get("count") or 0)
        pulses = [
            {
                "name": p.get("name"),
                "tags": (p.get("tags") or [])[:6],
                "adversary": p.get("adversary"),
                "created": p.get("created"),
            }
            for p in (pulse_info.get("pulses") or [])[:8]
        ]

        tags = sorted(list({t for p in pulses for t in p.get("tags", [])}))[:15]

        risk_signals: List[Dict[str, Any]] = []
        if pulse_count >= 5:
            risk_signals.append({
                "key": "otx_pulses_high",
                "label": f"AlienVault OTX: Listed in {pulse_count} Threat Pulses",
                "score": min(40.0, 15.0 + pulse_count * 2.0),
                "severity": "high" if pulse_count >= 15 else "medium",
                "detail": f"Matched {pulse_count} OTX pulses (tags: {', '.join(tags[:5]) or 'general'}).",
            })
        elif pulse_count >= 1:
            risk_signals.append({
                "key": "otx_pulses_low",
                "label": f"AlienVault OTX: {pulse_count} Threat Pulse Reference(s)",
                "score": 10.0,
                "severity": "low",
                "detail": f"Referenced in {pulse_count} OTX community pulse(s).",
            })

        summary = (
            f"Found in {pulse_count} threat pulse(s)"
            if pulse_count > 0
            else "No OTX threat pulse references"
        )
        return self.ok(
            summary=summary,
            data={
                "pulse_count": pulse_count,
                "tags": tags,
                "pulses": pulses,
                "reputation": j.get("reputation"),
                "country_name": j.get("country_name"),
                "asn": j.get("asn"),
            },
            risk_signals=risk_signals,
        )

    async def test_connection(self, config: Dict[str, Any]) -> Dict[str, Any]:
        api_key = str((config or {}).get("api_key", "")).strip()
        if not api_key:
            return {"ok": False, "message": "Please enter an AlienVault OTX API key first."}
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.get(
                    f"{OTX_BASE}/users/me",
                    headers={"X-OTX-API-KEY": api_key},
                )
                if resp.status_code == 200:
                    user = resp.json().get("username", "authenticated")
                    return {"ok": True, "message": f"AlienVault OTX key verified (user: {user})."}
                return {"ok": False, "message": f"OTX authentication failed (HTTP {resp.status_code})."}
        except Exception as exc:
            return {"ok": False, "message": f"Connection failed: {exc}"}
