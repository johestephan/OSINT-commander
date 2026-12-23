"""
Sovereign Provider: RDAP & WHOIS Registry Lookup (IP + Domain)
Uses live RDAP JSON APIs with native `whois` CLI fallback.
Extracts registration age, registrar, CIDR, network org, nameservers, and abuse contacts.

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

import asyncio
import datetime
import re
from typing import Any, Dict, List, Optional
import httpx

from base_provider import BaseEnrichmentProvider
from models import is_public_ip
from net_config import get_httpx_kwargs

_EMAIL_EXTRACT_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")


def _extract_vcard_field(vcard: Any, field: str) -> Optional[str]:
    if not isinstance(vcard, list) or len(vcard) < 2:
        return None
    for entry in vcard[1]:
        if isinstance(entry, list) and len(entry) >= 4 and entry[0] == field:
            val = entry[3]
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


def _compute_age_days(iso_date: Optional[str]) -> Optional[int]:
    if not iso_date:
        return None
    try:
        dt = datetime.datetime.fromisoformat(iso_date.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        now = datetime.datetime.now(datetime.timezone.utc)
        return max(0, (now - dt).days)
    except Exception:
        return None


async def _run_cli_whois(target: str, server: str = "") -> str:
    """Fallback or primary query via the container's native `whois` binary with optional -h server."""
    cmd = ["whois"]
    srv = (server or "").strip()
    if srv:
        if ":" in srv and srv.count(":") == 1:
            host, port = srv.rsplit(":", 1)
            if port.isdigit():
                cmd.extend(["-h", host, "-p", port])
            else:
                cmd.extend(["-h", srv])
        else:
            cmd.extend(["-h", srv])
    cmd.append(target)

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=6.5)
        return stdout.decode("utf-8", errors="replace")
    except Exception:
        return ""


def _parse_cli_whois(raw: str, obs_type: str) -> Dict[str, Any]:
    parsed: Dict[str, Any] = {}
    if not raw:
        return parsed

    patterns = {
        "registrar": r"(?im)^\s*(?:Registrar Name|Registrar):[ \t]+(.+)$",
        "org": r"(?im)^\s*(?:OrgName|Organization|Registrant Organization|org-name|descr):[ \t]+(.+)$",
        "country": r"(?im)^\s*(?:Country|Registrant Country):[ \t]+([A-Za-z]{2})\b",
        "cidr": r"(?im)^\s*(?:CIDR|inetnum|route|route6):[ \t]+(.+)$",
        "network_name": r"(?im)^\s*(?:NetName|netname):[ \t]+(.+)$",
        "created_date": r"(?im)^\s*(?:Creation Date|Created|RegDate|created):[ \t]+(.+)$",
        "expiration_date": r"(?im)^\s*(?:Registry Expiry Date|Expiration Date|Expiry Date|paid-till):[ \t]+(.+)$",
        "abuse_email": r"(?im)^\s*(?:OrgAbuseEmail|Registrar Abuse Contact Email|abuse-mailbox):[ \t]+(.+)$",
    }
    for key, pat in patterns.items():
        m = re.search(pat, raw)
        if m:
            parsed[key] = m.group(1).strip()

    ns_matches = re.findall(r"(?im)^\s*(?:Name Server|nserver):\s*([a-zA-Z0-9.\-]+)", raw)
    if ns_matches:
        parsed["nameservers"] = sorted(list({n.lower().rstrip(".") for n in ns_matches}))[:8]

    if "abuse_email" not in parsed:
        emails = [e for e in _EMAIL_EXTRACT_RE.findall(raw) if "abuse" in e.lower()]
        if emails:
            parsed["abuse_email"] = emails[0].lower()

    parsed["raw_excerpt"] = "\n".join(
        line for line in raw.splitlines() if line.strip() and not line.strip().startswith(("%", "#"))
    )[:1800]
    parsed["source"] = "whois_cli"
    return parsed


class WhoisRdapProvider(BaseEnrichmentProvider):
    id = "whois_rdap"
    name = "RDAP & WHOIS Registry"
    category = "sovereign"
    supported_types = ["ip", "domain"]
    requires_api_key = False
    default_ttl = 3600

    async def enrich(
        self, observable: str, obs_type: str, config: Dict[str, Any], ctx: Dict[str, Any]
    ) -> Dict[str, Any]:
        if obs_type == "ip" and not is_public_ip(observable):
            return self.skipped(
                f"{observable} is a non-public IP address (private/loopback/reserved)",
                {"ip": observable, "scope": "non_public"},
            )

        data: Dict[str, Any] = {}
        discovered: List[Dict[str, Any]] = []
        risk_signals: List[Dict[str, Any]] = []

        net_cfg = ctx.get("network") or {}
        rdap_base = str(net_cfg.get("custom_rdap_url") or "https://rdap.org").strip().rstrip("/")
        prefer_cli = bool(net_cfg.get("prefer_cli_whois", False))
        custom_whois = str(net_cfg.get("custom_whois_server") or "").strip()
        tld_overrides = net_cfg.get("whois_tld_overrides") or {}

        # Select per-TLD WHOIS server override if applicable for domains
        selected_whois_server = custom_whois
        if obs_type == "domain" and "." in observable and isinstance(tld_overrides, dict):
            tld = observable.rsplit(".", 1)[-1].lower().lstrip(".")
            if tld in tld_overrides and str(tld_overrides[tld]).strip():
                selected_whois_server = str(tld_overrides[tld]).strip()
            elif f".{tld}" in tld_overrides and str(tld_overrides[f".{tld}"]).strip():
                selected_whois_server = str(tld_overrides[f".{tld}"]).strip()

        url = (
            f"{rdap_base}/ip/{observable}"
            if obs_type == "ip"
            else f"{rdap_base}/domain/{observable}"
        )

        # Option A: If user prefers custom WHOIS server first (or configured a TLD override)
        if prefer_cli or (selected_whois_server and not prefer_cli and obs_type == "domain" and "." in observable and observable.rsplit(".", 1)[-1].lower() in tld_overrides):
            raw_whois = await _run_cli_whois(observable, selected_whois_server)
            cli_data = _parse_cli_whois(raw_whois, obs_type)
            if cli_data:
                data.update(cli_data)
                if selected_whois_server:
                    data["whois_server_used"] = selected_whois_server

        # 1. Live RDAP query (fills primary or remaining structured fields)
        if not data or (obs_type == "domain" and not data.get("created_date")) or (obs_type == "ip" and not data.get("network_name")):
            try:
                async with httpx.AsyncClient(**get_httpx_kwargs(net_cfg, timeout=6.0, follow_redirects=True)) as client:
                    resp = await client.get(url, headers={"Accept": "application/rdap+json, application/json"})
                    if resp.status_code == 200:
                        rdap = resp.json()
                        rdap_parsed = self._parse_rdap(rdap, observable, obs_type)
                        for k, v in rdap_parsed.items():
                            if v and not data.get(k):
                                data[k] = v
                        if not data.get("source"):
                            data["source"] = "rdap"
                        data["rdap_endpoint"] = rdap_base
            except Exception:
                pass

        # 2. Fallback to native `whois` CLI if RDAP failed or missed key fields
        if not prefer_cli and (not data or (obs_type == "domain" and not data.get("created_date")) or (obs_type == "ip" and not data.get("network_name"))):
            raw_whois = await _run_cli_whois(observable, selected_whois_server)
            cli_data = _parse_cli_whois(raw_whois, obs_type)
            for k, v in cli_data.items():
                if v and not data.get(k):
                    data[k] = v
            if selected_whois_server and cli_data:
                data["whois_server_used"] = selected_whois_server

        if not data:
            return self.not_found(f"No RDAP/WHOIS record found for {observable}")

        # Calculate registration age if created_date looks ISO-parseable
        age_days = _compute_age_days(data.get("created_date"))
        if age_days is not None:
            data["age_days"] = age_days
            if obs_type == "domain":
                data["is_newly_registered"] = age_days <= 30
                if age_days <= 7:
                    risk_signals.append({
                        "key": "whois_zero_day_domain",
                        "label": "Freshly Registered Domain (<= 7 days)",
                        "score": 30.0,
                        "severity": "high",
                        "detail": f"Domain {observable} is only {age_days} day(s) old.",
                    })
                elif age_days <= 30:
                    risk_signals.append({
                        "key": "whois_new_domain",
                        "label": "Newly Registered Domain (<= 30 days)",
                        "score": 18.0,
                        "severity": "medium",
                        "detail": f"Domain {observable} was registered {age_days} days ago.",
                    })

        # Discover abuse contact email as lightweight chain metadata
        abuse_email = data.get("abuse_email")
        if abuse_email and "@" in abuse_email:
            data["abuse_email"] = abuse_email.lower()

        if obs_type == "ip":
            net_name = data.get("network_name") or data.get("org") or "Unknown Network"
            cidr = data.get("cidr") or data.get("start_address", "")
            country = data.get("country") or "??"
            summary = f"{net_name} ({cidr}) [{country}]"
        else:
            registrar = data.get("registrar") or "Unknown Registrar"
            age_txt = f" — {age_days}d old" if age_days is not None else ""
            summary = f"Registrar: {registrar}{age_txt}"

        return self.ok(summary=summary, data=data, discovered=discovered, risk_signals=risk_signals)

    def _parse_rdap(self, rdap: Dict[str, Any], observable: str, obs_type: str) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        events = rdap.get("events") or []
        for ev in events:
            action = ev.get("eventAction")
            if action == "registration" and not out.get("created_date"):
                out["created_date"] = ev.get("eventDate")
            elif action == "expiration" and not out.get("expiration_date"):
                out["expiration_date"] = ev.get("eventDate")
            elif action == "last changed" and not out.get("updated_date"):
                out["updated_date"] = ev.get("eventDate")

        out["status"] = rdap.get("status") or []
        if rdap.get("country"):
            out["country"] = rdap.get("country")

        if obs_type == "ip":
            out["handle"] = rdap.get("handle")
            out["network_name"] = rdap.get("name")
            out["ip_version"] = rdap.get("ipVersion")
            out["start_address"] = rdap.get("startAddress")
            out["end_address"] = rdap.get("endAddress")
            cidrs = []
            for c in rdap.get("cidr0_cidrs") or []:
                prefix = c.get("v4prefix") or c.get("v6prefix")
                length = c.get("length")
                if prefix and length is not None:
                    cidrs.append(f"{prefix}/{length}")
            if cidrs:
                out["cidr"] = ", ".join(cidrs)
        else:
            ns = [
                n.get("ldhName", "").lower().rstrip(".")
                for n in (rdap.get("nameservers") or [])
                if n.get("ldhName")
            ]
            if ns:
                out["nameservers"] = ns[:10]

        # Extract entities (registrar, registrant org, abuse email)
        def walk_entities(entities: List[Dict[str, Any]]):
            for ent in entities or []:
                roles = [r.lower() for r in (ent.get("roles") or [])]
                vcard = ent.get("vcardArray")
                fn = _extract_vcard_field(vcard, "fn")
                email = _extract_vcard_field(vcard, "email")

                if "registrar" in roles and fn and not out.get("registrar"):
                    out["registrar"] = fn
                if ("registrant" in roles or "administrative" in roles or "technical" in roles) and fn and not out.get("org"):
                    out["org"] = fn
                if "abuse" in roles and email and not out.get("abuse_email"):
                    out["abuse_email"] = email.lower()
                if email and "abuse" in email.lower() and not out.get("abuse_email"):
                    out["abuse_email"] = email.lower()

                walk_entities(ent.get("entities") or [])

        walk_entities(rdap.get("entities") or [])
        return {k: v for k, v in out.items() if v is not None and v != ""}
