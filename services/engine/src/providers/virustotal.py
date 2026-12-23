"""
3rd-Party Provider: VirusTotal API v3
Enriches IPs, Domains, URLs, and File Hashes against 70+ security engines.

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

import base64
from typing import Any, Dict, List
import httpx

from base_provider import BaseEnrichmentProvider
from models import is_public_ip

VT_BASE = "https://www.virustotal.com/api/v3"


class VirusTotalProvider(BaseEnrichmentProvider):
    id = "virustotal"
    name = "VirusTotal Multi-Engine Intel"
    category = "third_party"
    supported_types = ["ip", "domain", "url", "hash"]
    requires_api_key = True
    default_ttl = 3600

    async def enrich(
        self, observable: str, obs_type: str, config: Dict[str, Any], ctx: Dict[str, Any]
    ) -> Dict[str, Any]:
        api_key = str((config or {}).get("api_key", "")).strip()
        if not api_key:
            return self.skipped("VirusTotal API key not configured")
        if obs_type == "ip" and not is_public_ip(observable):
            return self.skipped(f"Skipping VirusTotal for non-public IP {observable}")

        if obs_type == "ip":
            endpoint = f"{VT_BASE}/ip_addresses/{observable}"
        elif obs_type == "domain":
            endpoint = f"{VT_BASE}/domains/{observable}"
        elif obs_type == "hash":
            endpoint = f"{VT_BASE}/files/{observable}"
        elif obs_type == "url":
            url_id = base64.urlsafe_b64encode(observable.encode("utf-8")).decode("ascii").rstrip("=")
            endpoint = f"{VT_BASE}/urls/{url_id}"
        else:
            return self.skipped(f"Unsupported type {obs_type}")

        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.get(endpoint, headers={"x-apikey": api_key})
                if resp.status_code == 401:
                    return self.error("VirusTotal API key is invalid (HTTP 401)")
                if resp.status_code == 429:
                    return self.error("VirusTotal API quota / rate limit exceeded (HTTP 429)")
                if resp.status_code == 404:
                    return self.not_found(f"No VirusTotal record found for {observable}")
                if resp.status_code != 200:
                    return self.error(f"VirusTotal returned HTTP {resp.status_code}")
                payload = resp.json()
        except Exception as exc:
            return self.error(f"VirusTotal request failed: {exc}")

        attrs = (payload.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious") or 0)
        suspicious = int(stats.get("suspicious") or 0)
        harmless = int(stats.get("harmless") or 0)
        undetected = int(stats.get("undetected") or 0)
        total = malicious + suspicious + harmless + undetected
        reputation = attrs.get("reputation")

        # Extract top flagging vendor names
        flagged_engines: List[Dict[str, str]] = []
        for eng, detail in (attrs.get("last_analysis_results") or {}).items():
            cat = detail.get("category")
            if cat in ("malicious", "suspicious"):
                flagged_engines.append({
                    "engine": eng,
                    "category": cat,
                    "result": detail.get("result") or cat,
                })

        risk_signals: List[Dict[str, Any]] = []
        if malicious >= 5:
            risk_signals.append({
                "key": "vt_malicious_high",
                "label": f"VirusTotal: {malicious}/{total} Engines Flagged Malicious",
                "score": min(75.0, 35.0 + malicious * 3.0),
                "severity": "critical" if malicious >= 10 else "high",
                "detail": f"{malicious} vendors flagged {observable} as malicious ({', '.join(e['engine'] for e in flagged_engines[:5])}).",
            })
        elif malicious >= 1:
            risk_signals.append({
                "key": "vt_malicious_low",
                "label": f"VirusTotal: {malicious}/{total} Engine(s) Flagged Malicious",
                "score": 15.0 + malicious * 6.0,
                "severity": "medium",
                "detail": f"{malicious} vendor(s) flagged {observable} ({', '.join(e['engine'] for e in flagged_engines[:4])}).",
            })
        elif suspicious >= 2:
            risk_signals.append({
                "key": "vt_suspicious",
                "label": f"VirusTotal: {suspicious} Suspicious Detections",
                "score": 12.0,
                "severity": "low",
                "detail": f"{suspicious} engines marked {observable} suspicious.",
            })

        data: Dict[str, Any] = {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "total_engines": total,
            "reputation": reputation,
            "tags": (attrs.get("tags") or [])[:15],
            "flagged_engines": flagged_engines[:15],
            "gui_link": self._gui_link(observable, obs_type),
        }

        if obs_type == "ip":
            data["as_owner"] = attrs.get("as_owner")
            data["asn"] = f"AS{attrs['asn']}" if attrs.get("asn") else None
            data["country"] = attrs.get("country")
            data["network"] = attrs.get("network")
        elif obs_type == "domain":
            data["registrar"] = attrs.get("registrar")
            data["categories"] = attrs.get("categories") or {}
        elif obs_type == "hash":
            data["meaningful_name"] = attrs.get("meaningful_name")
            data["type_description"] = attrs.get("type_description")
            data["size"] = attrs.get("size")
            data["sha256"] = attrs.get("sha256")
            data["md5"] = attrs.get("md5")

        verdict_txt = f"{malicious}/{total} malicious"
        if suspicious:
            verdict_txt += f", {suspicious} suspicious"
        if reputation is not None:
            verdict_txt += f" (rep: {reputation})"

        return self.ok(summary=verdict_txt, data=data, risk_signals=risk_signals)

    @staticmethod
    def _gui_link(observable: str, obs_type: str) -> str:
        if obs_type == "ip":
            return f"https://www.virustotal.com/gui/ip-address/{observable}"
        if obs_type == "domain":
            return f"https://www.virustotal.com/gui/domain/{observable}"
        if obs_type == "hash":
            return f"https://www.virustotal.com/gui/file/{observable}"
        url_id = base64.urlsafe_b64encode(observable.encode("utf-8")).decode("ascii").rstrip("=")
        return f"https://www.virustotal.com/gui/url/{url_id}"

    async def test_connection(self, config: Dict[str, Any]) -> Dict[str, Any]:
        api_key = str((config or {}).get("api_key", "")).strip()
        if not api_key:
            return {"ok": False, "message": "Please enter a VirusTotal API v3 key first."}
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.get(
                    f"{VT_BASE}/ip_addresses/8.8.8.8",
                    headers={"x-apikey": api_key},
                )
                if resp.status_code == 200:
                    return {"ok": True, "message": "VirusTotal API v3 key verified successfully!"}
                if resp.status_code == 401:
                    return {"ok": False, "message": "Authentication failed (HTTP 401): Invalid API key."}
                if resp.status_code == 429:
                    return {"ok": True, "message": "API key recognized, but currently rate-limited (HTTP 429)."}
                return {"ok": False, "message": f"Unexpected response: HTTP {resp.status_code}"}
        except Exception as exc:
            return {"ok": False, "message": f"Connection failed: {exc}"}
