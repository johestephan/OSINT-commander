"""
Sovereign Provider: TLS Certificate & HTTP Header Inspector
Performs safe TLS handshake (port 443) and HTTP header check with strict SSRF guard
(blocks private, loopback, link-local, and metadata IPs).
Chains TLS Certificate SAN domains into the investigation graph!

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

import asyncio
import datetime
import re
import socket
import ssl
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from base_provider import BaseEnrichmentProvider
from models import extract_registrable_domain, is_public_ip
from net_config import get_httpx_kwargs

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _resolve_and_verify_public(host: str) -> Optional[str]:
    """Resolves host and guarantees ALL resolved IPs are public (SSRF protection)."""
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
        ips = list({info[4][0] for info in infos})
        if not ips:
            return None
        for ip in ips:
            if not is_public_ip(ip):
                return None
        return ips[0]
    except Exception:
        return None


def _inspect_tls_sync(host: str, port: int = 443, is_ip: bool = False) -> Optional[Dict[str, Any]]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=4.0) as sock:
            sni = None if is_ip else host
            with ctx.wrap_socket(sock, server_hostname=sni) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)
                cipher = ssock.cipher()
                tls_version = ssock.version()
                if not der_cert:
                    return None
                cert = x509.load_der_x509_certificate(der_cert)

                def _get_cn(name: x509.Name) -> str:
                    attrs = name.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
                    return attrs[0].value if attrs else ""

                def _get_org(name: x509.Name) -> str:
                    attrs = name.get_attributes_for_oid(x509.oid.NameOID.ORGANIZATION_NAME)
                    return attrs[0].value if attrs else ""

                sans: List[str] = []
                try:
                    ext = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
                    sans = [str(v) for v in ext.value.get_values_for_type(x509.DNSName)]
                except Exception:
                    pass

                not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
                not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
                now = datetime.datetime.now(datetime.timezone.utc)
                days_remaining = (not_after - now).days

                return {
                    "subject_cn": _get_cn(cert.subject),
                    "subject_org": _get_org(cert.subject),
                    "issuer_cn": _get_cn(cert.issuer),
                    "issuer_org": _get_org(cert.issuer),
                    "sans": sans[:25],
                    "san_count": len(sans),
                    "not_before": not_before.isoformat(),
                    "not_after": not_after.isoformat(),
                    "days_remaining": days_remaining,
                    "is_expired": days_remaining < 0,
                    "is_self_signed": cert.issuer == cert.subject,
                    "tls_version": tls_version,
                    "cipher": cipher[0] if cipher else None,
                    "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
                }
    except Exception:
        return None


class WebTlsProvider(BaseEnrichmentProvider):
    id = "web_tls"
    name = "TLS Certificate & HTTP Inspector"
    category = "sovereign"
    supported_types = ["ip", "domain", "url"]
    requires_api_key = False
    is_active_probe = True
    default_ttl = 1800

    async def enrich(
        self, observable: str, obs_type: str, config: Dict[str, Any], ctx: Dict[str, Any]
    ) -> Dict[str, Any]:
        if obs_type == "ip":
            if not is_public_ip(observable):
                return self.skipped("Blocked active probe on non-public IP (SSRF protection)")
            host = observable
            target_url = f"https://{observable}/"
            port = 443
        elif obs_type == "domain":
            resolved = await asyncio.to_thread(_resolve_and_verify_public, observable)
            if not resolved:
                return self.skipped(f"Domain {observable} did not resolve to a public IP (SSRF guard)")
            host = observable
            target_url = f"https://{observable}/"
            port = 443
        else:
            parsed = urlparse(observable)
            host = (parsed.hostname or "").strip().lower()
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            resolved = await asyncio.to_thread(_resolve_and_verify_public, host)
            if not resolved:
                return self.skipped("URL host resolves to a non-public IP (SSRF guard)")
            target_url = observable

        net_cfg = ctx.get("network") or {}
        tls_info = await asyncio.to_thread(_inspect_tls_sync, host, port if port == 443 else 443, obs_type == "ip")
        http_info = await self._inspect_http(target_url, obs_type, net_cfg)

        if not tls_info and not http_info:
            return self.not_found(f"No responsive HTTPS/HTTP service on {host}")

        discovered: List[Dict[str, Any]] = []
        risk_signals: List[Dict[str, Any]] = []

        if tls_info:
            if tls_info.get("is_expired"):
                risk_signals.append({
                    "key": "tls_expired",
                    "label": "Expired TLS Certificate",
                    "score": 15.0,
                    "severity": "medium",
                    "detail": f"TLS certificate for {host} expired ({tls_info['not_after']}).",
                })
            if tls_info.get("is_self_signed"):
                risk_signals.append({
                    "key": "tls_self_signed",
                    "label": "Self-Signed TLS Certificate",
                    "score": 12.0,
                    "severity": "low",
                    "detail": f"TLS certificate on {host} is self-signed.",
                })

            # Chain IP -> TLS Certificate SAN domain!
            if obs_type == "ip":
                seen = set()
                candidates = [tls_info.get("subject_cn", "")] + (tls_info.get("sans") or [])[:5]
                for cand in candidates:
                    root = extract_registrable_domain(cand)
                    if root and root not in seen:
                        seen.add(root)
                        discovered.append({
                            "value": root,
                            "type": "domain",
                            "relation": "TLS_SAN",
                            "reason": f"Domain extracted from TLS certificate on {observable} ({cand})",
                        })
                        if len(discovered) >= 2:
                            break

        parts = []
        if tls_info:
            parts.append(f"TLS: {tls_info.get('issuer_org') or tls_info.get('issuer_cn') or 'Cert'} (CN: {tls_info.get('subject_cn') or '?'})")
        if http_info:
            parts.append(f"HTTP {http_info.get('status_code')} ({http_info.get('server') or 'unknown server'})")

        return self.ok(
            summary=" | ".join(parts),
            data={"tls": tls_info, "http": http_info},
            discovered=discovered,
            risk_signals=risk_signals,
        )

    async def _inspect_http(self, url: str, obs_type: str, net_cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        try:
            async with httpx.AsyncClient(
                **get_httpx_kwargs(
                    net_cfg,
                    timeout=5.0,
                    follow_redirects=True,
                    max_redirects=4,
                    verify=False,
                    headers={"User-Agent": "OSINT-Commander/1.0 (+sovereign-enrichment)"},
                )
            ) as client:
                resp = await client.get(url)
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                title = ""
                if "text/html" in hdrs.get("content-type", "").lower():
                    m = _TITLE_RE.search(resp.text[:16384])
                    if m:
                        title = " ".join(m.group(1).split())[:140]

                sec_headers = {
                    "hsts": "strict-transport-security" in hdrs,
                    "csp": "content-security-policy" in hdrs,
                    "x_frame_options": "x-frame-options" in hdrs,
                    "x_content_type_options": "x-content-type-options" in hdrs,
                }
                return {
                    "status_code": resp.status_code,
                    "final_url": str(resp.url),
                    "redirect_count": len(resp.history),
                    "server": hdrs.get("server"),
                    "powered_by": hdrs.get("x-powered-by"),
                    "content_type": hdrs.get("content-type"),
                    "title": title,
                    "security_headers": sec_headers,
                }
        except Exception:
            return None
