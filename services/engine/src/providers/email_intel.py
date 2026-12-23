"""
Sovereign Provider: Email Syntax, Role & Provider Intelligence
Extracts domain and chains automatically into Domain DNS (MX/SPF/DMARC) & WHOIS.

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

import hashlib
from typing import Any, Dict, List

from base_provider import BaseEnrichmentProvider

DISPOSABLE_DOMAINS = {
    "mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com",
    "throwaway.email", "yopmail.com", "sharklasers.com", "trashmail.com",
    "getnada.com", "temp-mail.org", "dispostable.com", "maildrop.cc",
}

FREE_WEBMAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
    "yahoo.com", "icloud.com", "proton.me", "protonmail.com", "gmx.de",
    "web.de", "aol.com", "yandex.com", "zoho.com",
}

ROLE_ACCOUNTS = {
    "admin", "administrator", "abuse", "security", "postmaster", "hostmaster",
    "noc", "soc", "info", "support", "billing", "sales", "noreply", "no-reply",
}


class EmailIntelProvider(BaseEnrichmentProvider):
    id = "email_intel"
    name = "Email Syntax & Provider Intel"
    category = "sovereign"
    supported_types = ["email"]
    requires_api_key = False
    default_ttl = 3600

    async def enrich(
        self, observable: str, obs_type: str, config: Dict[str, Any], ctx: Dict[str, Any]
    ) -> Dict[str, Any]:
        local_part, _, domain = observable.partition("@")
        domain = domain.lower().strip()
        base_local = local_part.split("+")[0].lower()

        is_disposable = domain in DISPOSABLE_DOMAINS
        is_free_webmail = domain in FREE_WEBMAIL_DOMAINS
        is_role_account = base_local in ROLE_ACCOUNTS
        has_plus_alias = "+" in local_part
        md5_hash = hashlib.md5(observable.strip().lower().encode("utf-8")).hexdigest()

        risk_signals: List[Dict[str, Any]] = []
        if is_disposable:
            risk_signals.append({
                "key": "disposable_email",
                "label": "Disposable / Burnable Email Provider",
                "score": 25.0,
                "severity": "medium",
                "detail": f"Domain '{domain}' is a known disposable email service.",
            })

        discovered = [{
            "value": domain,
            "type": "domain",
            "relation": "EMAIL_DOMAIN",
            "reason": f"Domain extracted from email address {observable}",
            "same_depth": True,
        }]

        provider_class = (
            "Disposable" if is_disposable else ("Free Webmail" if is_free_webmail else "Custom / Corporate Domain")
        )
        summary = f"{provider_class} ({domain})" + (" · Role Account" if is_role_account else "")

        return self.ok(
            summary=summary,
            data={
                "local_part": local_part,
                "domain": domain,
                "provider_class": provider_class,
                "is_disposable": is_disposable,
                "is_free_webmail": is_free_webmail,
                "is_role_account": is_role_account,
                "has_plus_alias": has_plus_alias,
                "email_md5": md5_hash,
            },
            discovered=discovered,
            risk_signals=risk_signals,
        )
