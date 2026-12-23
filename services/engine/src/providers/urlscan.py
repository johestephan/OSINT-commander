"""
3rd-Party Provider: URLScan.io Passive Search API
Searches historical URLScan.io web scans, verdicts, screenshots, and linked infrastructure.

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

from typing import Any, Dict, List
from urllib.parse import urlparse
import httpx

from base_provider import BaseEnrichmentProvider
from models import is_public_ip

URLSCAN_SEARCH = "https://urlscan.io/api/v1/search/"


class UrlScanProvider(BaseEnrichmentProvider):
    id = "urlscan"
    name = "URLScan.io Passive Search"
    category = "third_party"
    supported_types = ["ip", "domain", "url"]
    requires_api_key = True
    default_ttl = 3600

    async def enrich(
        self, observable: str, obs_type: str, config: Dict[str, Any], ctx: Dict[str, Any]
    ) -> Dict[str, Any]:
        api_key = str((config or {}).get("api_key", "")).strip()
        if not api_key:
            return self.skipped("URLScan.io API key not configured")
        if obs_type == "ip" and not is_public_ip(observable):
            return self.skipped(f"Skipping URLScan.io for non-public IP {observable}")

        if obs_type == "ip":
            query = f"page.ip:{observable}"
        elif obs_type == "domain":
            query = f"domain:{observable}"
        else:
            host = urlparse(observable).hostname or observable
            query = f"domain:{host}"

        try:
            async with httpx.AsyncClient(timeout=7.5) as client:
                resp = await client.get(
                    URLSCAN_SEARCH,
                    params={"q": query, "size": 10},
                    headers={"API-Key": api_key},
                )
                if resp.status_code in (401, 403):
                    return self.error(f"URLScan.io API key invalid (HTTP {resp.status_code})")
                if resp.status_code != 200:
                    return self.error(f"URLScan.io returned HTTP {resp.status_code}")
                j = resp.json()
        except Exception as exc:
            return self.error(f"URLScan.io search failed: {exc}")

        results = j.get("results") or []
        total = int(j.get("total") or len(results))
        if not results:
            return self.not_found(f"No historical URLScan.io captures for {observable}", {"total": 0})

        scans = []
        malicious_hits = 0
        for item in results[:8]:
            page = item.get("page") or {}
            task = item.get("task") or {}
            verdicts = (item.get("verdicts") or {}).get("overall") or {}
            if verdicts.get("malicious"):
                malicious_hits += 1
            scans.append({
                "url": page.get("url") or task.get("url"),
                "domain": page.get("domain"),
                "ip": page.get("ip"),
                "status": page.get("status"),
                "server": page.get("server"),
                "time": task.get("time"),
                "screenshot": item.get("screenshot"),
                "result_link": item.get("result"),
            })

        risk_signals: List[Dict[str, Any]] = []
        if malicious_hits > 0:
            risk_signals.append({
                "key": "urlscan_malicious",
                "label": f"URLScan.io: {malicious_hits} Malicious Scan Verdict(s)",
                "score": 30.0,
                "severity": "high",
                "detail": f"URLScan.io flagged {malicious_hits} historical capture(s) as malicious.",
            })

        return self.ok(
            summary=f"{total} historical scan(s) found ({malicious_hits} flagged malicious)",
            data={"total": total, "malicious_hits": malicious_hits, "recent_scans": scans},
            risk_signals=risk_signals,
        )

    async def test_connection(self, config: Dict[str, Any]) -> Dict[str, Any]:
        api_key = str((config or {}).get("api_key", "")).strip()
        if not api_key:
            return {"ok": False, "message": "Please enter a URLScan.io API key first."}
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.get(
                    "https://urlscan.io/user/quotas/",
                    headers={"API-Key": api_key},
                )
                if resp.status_code == 200:
                    return {"ok": True, "message": "URLScan.io API key verified successfully!"}
                return {"ok": False, "message": f"URLScan.io auth failed (HTTP {resp.status_code})."}
        except Exception as exc:
            return {"ok": False, "message": f"Connection failed: {exc}"}
