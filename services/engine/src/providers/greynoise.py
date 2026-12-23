"""
3rd-Party Provider: GreyNoise Community API
Distinguishes benign internet services (RIOT) and mass scanners (Noise) from targeted threats.

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

from typing import Any, Dict, List
import httpx

from base_provider import BaseEnrichmentProvider
from models import is_public_ip

GN_BASE = "https://api.greynoise.io/v3/community"


class GreyNoiseProvider(BaseEnrichmentProvider):
    id = "greynoise"
    name = "GreyNoise Context"
    category = "third_party"
    supported_types = ["ip"]
    requires_api_key = True
    default_ttl = 3600

    async def enrich(
        self, observable: str, obs_type: str, config: Dict[str, Any], ctx: Dict[str, Any]
    ) -> Dict[str, Any]:
        api_key = str((config or {}).get("api_key", "")).strip()
        if not api_key:
            return self.skipped("GreyNoise API key not configured")
        if not is_public_ip(observable):
            return self.skipped(f"Skipping GreyNoise for non-public IP {observable}")

        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.get(
                    f"{GN_BASE}/{observable}",
                    headers={"key": api_key, "Accept": "application/json"},
                )
                if resp.status_code == 401:
                    return self.error("GreyNoise API key invalid (HTTP 401)")
                if resp.status_code == 404:
                    return self.not_found(
                        "Not observed in GreyNoise scanner noise or RIOT datasets",
                        {"noise": False, "riot": False, "classification": "unknown"},
                    )
                if resp.status_code != 200:
                    return self.error(f"GreyNoise returned HTTP {resp.status_code}")
                j = resp.json()
        except Exception as exc:
            return self.error(f"GreyNoise lookup failed: {exc}")

        classification = j.get("classification") or "unknown"
        noise = bool(j.get("noise"))
        riot = bool(j.get("riot"))
        actor_name = j.get("name") or "Unknown"

        risk_signals: List[Dict[str, Any]] = []
        if classification == "malicious":
            risk_signals.append({
                "key": "greynoise_malicious",
                "label": f"GreyNoise Classified Malicious Scanner ({actor_name})",
                "score": 35.0,
                "severity": "high",
                "detail": f"GreyNoise observed {observable} performing malicious internet scanning.",
            })
        elif riot and classification == "benign":
            risk_signals.append({
                "key": "greynoise_riot_benign",
                "label": f"GreyNoise RIOT Verified Benign Service ({actor_name})",
                "score": -10.0,
                "severity": "info",
                "detail": f"{observable} belongs to known benign service: {actor_name}.",
            })

        summary = f"Classification: {classification.upper()} | Noise: {noise} | RIOT: {riot} ({actor_name})"
        return self.ok(
            summary=summary,
            data={
                "noise": noise,
                "riot": riot,
                "classification": classification,
                "name": actor_name,
                "last_seen": j.get("last_seen"),
                "message": j.get("message"),
                "gui_link": j.get("link") or f"https://viz.greynoise.io/ip/{observable}",
            },
            risk_signals=risk_signals,
        )

    async def test_connection(self, config: Dict[str, Any]) -> Dict[str, Any]:
        api_key = str((config or {}).get("api_key", "")).strip()
        if not api_key:
            return {"ok": False, "message": "Please enter a GreyNoise API key first."}
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.get(
                    f"{GN_BASE}/8.8.8.8",
                    headers={"key": api_key, "Accept": "application/json"},
                )
                if resp.status_code in (200, 404):
                    return {"ok": True, "message": "GreyNoise Community API key verified!"}
                if resp.status_code == 401:
                    return {"ok": False, "message": "Authentication failed (HTTP 401): Invalid GreyNoise key."}
                return {"ok": False, "message": f"Unexpected HTTP {resp.status_code}"}
        except Exception as exc:
            return {"ok": False, "message": f"Connection failed: {exc}"}
