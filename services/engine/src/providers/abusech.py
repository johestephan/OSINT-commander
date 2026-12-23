"""
Sovereign Provider: Abuse.ch URLhaus & MalwareBazaar
Keyless community threat intelligence for malicious hosts, URLs, and malware hashes.
Supports optional free Abuse.ch Auth-Key if configured.

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

from typing import Any, Dict, List
import httpx

from base_provider import BaseEnrichmentProvider
from models import is_public_ip


class AbuseChProvider(BaseEnrichmentProvider):
    id = "abusech"
    name = "Abuse.ch URLhaus & MalwareBazaar"
    category = "sovereign"
    supported_types = ["ip", "domain", "url", "hash"]
    requires_api_key = False
    default_ttl = 1800

    async def enrich(
        self, observable: str, obs_type: str, config: Dict[str, Any], ctx: Dict[str, Any]
    ) -> Dict[str, Any]:
        if obs_type == "ip" and not is_public_ip(observable):
            return self.skipped(f"Skipping Abuse.ch for non-public IP {observable}")

        auth_key = str((config or {}).get("auth_key", "")).strip()
        headers = {"User-Agent": "OSINT-Commander/1.0"}
        if auth_key:
            headers["Auth-Key"] = auth_key

        if obs_type == "hash":
            return await self._query_malwarebazaar(observable, headers)
        if obs_type == "url":
            return await self._query_urlhaus_url(observable, headers)
        return await self._query_urlhaus_host(observable, headers)

    async def _query_urlhaus_host(self, host: str, headers: Dict[str, str]) -> Dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=5.5) as client:
                resp = await client.post(
                    "https://urlhaus-api.abuse.ch/v1/host/",
                    data={"host": host},
                    headers=headers,
                )
                if resp.status_code == 401:
                    return self.skipped("URLhaus API requires a free Abuse.ch Auth-Key (configure in Settings)")
                if resp.status_code != 200:
                    return self.not_found(f"URLhaus returned HTTP {resp.status_code}")
                j = resp.json()
        except Exception as exc:
            return self.error(f"URLhaus query error: {exc}")

        status = j.get("query_status")
        if status == "no_results":
            return self.not_found(f"Clean — {host} not listed on Abuse.ch URLhaus", {"listed": False})
        if status != "ok":
            return self.not_found(f"URLhaus status: {status}", {"listed": False})

        url_count = int(j.get("url_count") or 0)
        urls = [
            {
                "url": u.get("url"),
                "status": u.get("url_status"),
                "threat": u.get("threat"),
                "tags": u.get("tags") or [],
                "date_added": u.get("date_added"),
            }
            for u in (j.get("urls") or [])[:10]
        ]

        risk_signals = [{
            "key": "urlhaus_host_listed",
            "label": f"Abuse.ch URLhaus Malware Host ({url_count} URLs)",
            "score": 45.0,
            "severity": "critical" if url_count >= 5 else "high",
            "detail": f"Host {host} has {url_count} malicious URL record(s) on Abuse.ch URLhaus.",
        }]

        return self.ok(
            summary=f"MALICIOUS: {url_count} URLhaus malware record(s) found",
            data={
                "listed": True,
                "url_count": url_count,
                "blacklists": j.get("blacklists") or {},
                "recent_urls": urls,
            },
            risk_signals=risk_signals,
        )

    async def _query_urlhaus_url(self, url: str, headers: Dict[str, str]) -> Dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=5.5) as client:
                resp = await client.post(
                    "https://urlhaus-api.abuse.ch/v1/url/",
                    data={"url": url},
                    headers=headers,
                )
                if resp.status_code == 401:
                    return self.skipped("URLhaus API requires a free Abuse.ch Auth-Key (configure in Settings)")
                if resp.status_code != 200:
                    return self.not_found(f"URLhaus returned HTTP {resp.status_code}")
                j = resp.json()
        except Exception as exc:
            return self.error(f"URLhaus URL query error: {exc}")

        if j.get("query_status") != "ok":
            return self.not_found("Clean — URL not listed on Abuse.ch URLhaus", {"listed": False})

        threat = j.get("threat", "malware_download")
        tags = j.get("tags") or []
        return self.ok(
            summary=f"MALICIOUS URL: {threat} ({', '.join(tags[:4]) or 'untagged'})",
            data={
                "listed": True,
                "url_status": j.get("url_status"),
                "threat": threat,
                "tags": tags,
                "reporter": j.get("reporter"),
                "date_added": j.get("date_added"),
            },
            risk_signals=[{
                "key": "urlhaus_url_listed",
                "label": f"Abuse.ch URLhaus Malicious URL ({threat})",
                "score": 65.0,
                "severity": "critical",
                "detail": f"Exact URL matched Abuse.ch URLhaus ({threat}, status: {j.get('url_status')}).",
            }],
        )

    async def _query_malwarebazaar(self, file_hash: str, headers: Dict[str, str]) -> Dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.post(
                    "https://mb-api.abuse.ch/api/v1/",
                    data={"query": "get_info", "hash": file_hash},
                    headers=headers,
                )
                if resp.status_code == 401:
                    return self.skipped("MalwareBazaar API requires a free Abuse.ch Auth-Key (configure in Settings)")
                if resp.status_code != 200:
                    return self.not_found(f"MalwareBazaar returned HTTP {resp.status_code}")
                j = resp.json()
        except Exception as exc:
            return self.error(f"MalwareBazaar query error: {exc}")

        if j.get("query_status") != "ok" or not j.get("data"):
            return self.not_found("Hash not found in Abuse.ch MalwareBazaar", {"listed": False})

        sample = j["data"][0]
        signature = sample.get("signature") or "Unknown Malware Family"
        tags = sample.get("tags") or []
        return self.ok(
            summary=f"MALWARE MATCH: {signature} ({sample.get('file_type_mime') or sample.get('file_type') or '?'})",
            data={
                "listed": True,
                "signature": signature,
                "file_name": sample.get("file_name"),
                "file_size": sample.get("file_size"),
                "file_type": sample.get("file_type"),
                "sha256": sample.get("sha256_hash"),
                "md5": sample.get("md5_hash"),
                "first_seen": sample.get("first_seen"),
                "tags": tags,
            },
            risk_signals=[{
                "key": "malwarebazaar_match",
                "label": f"MalwareBazaar Confirmed Malware ({signature})",
                "score": 85.0,
                "severity": "critical",
                "detail": f"File hash matches confirmed malware family '{signature}' in MalwareBazaar.",
            }],
        )
