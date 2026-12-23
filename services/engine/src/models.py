"""
OSINT Commander — Data Models, Observable Detection, Normalization & SSRF Guards

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

import ipaddress
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse
from pydantic import BaseModel, Field

try:
    import tldextract
    _TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
except Exception:
    _TLD_EXTRACTOR = None

_EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-zA-Z0-9\-]{1,63}(?<!-)(\.(?!-)[a-zA-Z0-9\-]{1,63}(?<!-))+$"
)
_MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
_SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")


def refang_observable(raw: str) -> str:
    """Converts common defanged IOC notations back to canonical form."""
    val = (raw or "").strip()
    val = re.sub(r"^hxxps://", "https://", val, flags=re.IGNORECASE)
    val = re.sub(r"^hxxp://", "http://", val, flags=re.IGNORECASE)
    val = val.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    val = val.replace("[@]", "@").replace("(@)", "@")
    val = val.replace("[:]", ":")
    return val.strip()


def defang_observable(value: str, obs_type: str) -> str:
    """Safely defangs URLs/domains/IPs for analyst copy-paste."""
    if obs_type == "url":
        out = re.sub(r"^https://", "hxxps://", value, flags=re.IGNORECASE)
        out = re.sub(r"^http://", "hxxp://", out, flags=re.IGNORECASE)
        return out.replace(".", "[.]")
    if obs_type in ("ip", "domain"):
        return value.replace(".", "[.]")
    if obs_type == "email":
        return value.replace("@", "[@]").replace(".", "[.]")
    return value


def detect_observable(raw: str, forced_type: Optional[str] = None) -> Tuple[str, str]:
    """
    Auto-detects and normalizes an observable into (normalized_value, obs_type).
    Supported types: ip, domain, url, email, hash
    """
    cleaned = refang_observable(raw)
    if not cleaned:
        raise ValueError("Observable cannot be empty.")

    if forced_type and forced_type in ("ip", "domain", "url", "email", "hash"):
        if forced_type == "ip":
            return str(ipaddress.ip_address(cleaned)), "ip"
        if forced_type in ("domain", "email", "hash"):
            return cleaned.lower().rstrip("."), forced_type
        return cleaned, forced_type

    # 1. URL (explicit scheme)
    if re.match(r"^https?://", cleaned, flags=re.IGNORECASE):
        parsed = urlparse(cleaned)
        if parsed.hostname:
            return cleaned, "url"

    # 2. IP Address (IPv4 or IPv6)
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        return str(ip_obj), "ip"
    except ValueError:
        pass

    # 3. Email
    if _EMAIL_RE.match(cleaned):
        return cleaned.lower(), "email"

    # 4. Cryptographic Hash (MD5, SHA1, SHA256)
    if _SHA256_RE.match(cleaned) or _SHA1_RE.match(cleaned) or _MD5_RE.match(cleaned):
        return cleaned.lower(), "hash"

    # 5. Domain / Hostname (strip trailing dot)
    candidate_domain = cleaned.lower().rstrip(".")
    if _DOMAIN_RE.match(candidate_domain):
        return candidate_domain, "domain"

    # 6. URL without scheme (contains slash with valid host before slash)
    if "/" in cleaned and not cleaned.startswith("/"):
        maybe_url = f"https://{cleaned}"
        parsed = urlparse(maybe_url)
        if parsed.hostname and _DOMAIN_RE.match(parsed.hostname.lower()):
            return maybe_url, "url"

    raise ValueError(
        f"Unable to detect observable type for '{cleaned}'. "
        "Provide a valid IPv4/IPv6 address, domain, URL, email address, or MD5/SHA1/SHA256 hash."
    )


def get_hash_algorithm(hash_str: str) -> str:
    length = len(hash_str.strip())
    if length == 32:
        return "md5"
    if length == 40:
        return "sha1"
    if length == 64:
        return "sha256"
    return "unknown"


def classify_ip(ip_str: str) -> Dict[str, Any]:
    """Classifies an IP address and enforces SSRF safety checks."""
    ip_obj = ipaddress.ip_address(ip_str)
    is_public = bool(ip_obj.is_global and not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ))
    scope = "public"
    if ip_obj.is_loopback:
        scope = "loopback"
    elif ip_obj.is_link_local:
        scope = "link_local"
    elif ip_obj.is_private:
        scope = "private_rfc1918"
    elif ip_obj.is_multicast:
        scope = "multicast"
    elif ip_obj.is_reserved or ip_obj.is_unspecified:
        scope = "reserved"

    return {
        "ip": str(ip_obj),
        "version": ip_obj.version,
        "is_public": is_public,
        "scope": scope,
        "reverse_pointer": ip_obj.reverse_pointer,
    }


def is_public_ip(ip_str: str) -> bool:
    try:
        return classify_ip(ip_str)["is_public"]
    except ValueError:
        return False


def extract_registrable_domain(hostname: str) -> Optional[str]:
    """Extracts the registrable root domain from a hostname (e.g., dns.google -> google.com)."""
    if not hostname:
        return None
    host = hostname.strip().lower().rstrip(".")
    # Ignore wildcard prefix
    if host.startswith("*."):
        host = host[2:]
    # Must not be an IP
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    if not _DOMAIN_RE.match(host):
        return None

    if _TLD_EXTRACTOR is not None:
        ext = _TLD_EXTRACTOR(host)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}".lower()

    parts = host.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return None


# --- API Request Models ---

class InvestigateRequest(BaseModel):
    observable: str = Field(..., min_length=1, max_length=2048)
    observable_type: Optional[str] = Field(default=None)
    max_depth: int = Field(default=2, ge=1, le=3)
    active_probing: bool = Field(default=True)
    bypass_cache: bool = Field(default=False)
    providers: Optional[List[str]] = Field(default=None)


class OnDemandEnrichRequest(BaseModel):
    provider_id: str
    observable: Optional[str] = None
    observable_type: Optional[str] = None
    bypass_cache: bool = True


class ProviderConfigUpdate(BaseModel):
    enabled: bool
    mode: str = Field(default="auto", pattern="^(auto|on_demand)$")
    config: Dict[str, Any] = Field(default_factory=dict)


class ProviderTestRequest(BaseModel):
    config: Dict[str, Any] = Field(default_factory=dict)


class SystemSettingsUpdate(BaseModel):
    default_max_depth: int = Field(default=2, ge=1, le=3)
    active_probing_enabled: bool = Field(default=True)
    cache_ttl_seconds: int = Field(default=1800, ge=0, le=86400)
    max_chain_nodes: int = Field(default=10, ge=1, le=25)
    custom_dns_servers: List[str] = Field(default_factory=list)
    dns_fallback_enabled: bool = Field(default=True)
    dns_timeout_seconds: float = Field(default=3.5, ge=0.5, le=15.0)
    allow_private_dns_ptr: bool = Field(default=False)
    custom_whois_server: str = Field(default="")
    whois_tld_overrides: Dict[str, str] = Field(default_factory=dict)
    custom_rdap_url: str = Field(default="https://rdap.org")
    prefer_cli_whois: bool = Field(default=False)
    custom_dnsbl_zones: List[str] = Field(default_factory=list)
    http_proxy: str = Field(default="")


class DnsTestRequest(BaseModel):
    server: str = Field(..., min_length=1, max_length=256)
    query: str = Field(default="github.com", min_length=1, max_length=256)
    rdtype: str = Field(default="A", pattern="^(A|AAAA|PTR|TXT|MX|NS)$")


class WhoisTestRequest(BaseModel):
    server: str = Field(..., min_length=1, max_length=256)
    query: str = Field(default="1.1.1.1", min_length=1, max_length=256)


class TokenCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    scopes: List[str] = Field(default_factory=lambda: ["investigate", "read", "webhook"])
    expires_in_days: Optional[int] = Field(default=None, ge=1, le=3650)


class TokenToggleRequest(BaseModel):
    enabled: bool


class WebhookCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    url: str = Field(..., min_length=8, max_length=2048)
    secret: str = Field(default="")
    min_risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    events: List[str] = Field(default_factory=lambda: ["investigation.completed", "webhook.completed"])
    enabled: bool = Field(default=True)


class WebhookUpdateRequest(BaseModel):
    enabled: Optional[bool] = None
    min_risk_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)


class ExternalEnrichRequest(BaseModel):
    observable: str = Field(..., min_length=1, max_length=2048)
    observable_type: Optional[str] = Field(default=None)
    max_depth: int = Field(default=2, ge=1, le=3)
    active_probing: bool = Field(default=True)
    bypass_cache: bool = Field(default=False)
    providers: Optional[List[str]] = Field(default=None)
    callback_url: Optional[str] = Field(default=None)
    callback_secret: Optional[str] = Field(default=None)
    async_mode: bool = Field(default=False)


class ExternalBatchEnrichRequest(BaseModel):
    observables: List[str] = Field(..., min_length=1, max_length=10)
    max_depth: int = Field(default=2, ge=1, le=3)
    active_probing: bool = Field(default=True)
    bypass_cache: bool = Field(default=False)
    callback_url: Optional[str] = Field(default=None)
    callback_secret: Optional[str] = Field(default=None)
    async_mode: bool = Field(default=False)
