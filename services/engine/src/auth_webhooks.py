"""
OSINT Commander — Token Authentication, Inbound IOC Extractor & Outbound Webhook Delivery

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

import asyncio
import hashlib
import hmac
import json
import os
import re
import secrets
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx
from fastapi import HTTPException, Query, Request

import database as db
from models import detect_observable, is_public_ip

VALID_SCOPES = ("investigate", "read", "webhook", "admin")

_IPV4_FIND_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_FIND_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
_EMAIL_FIND_RE = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b")
_HASH_FIND_RE = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")


def hash_token(plaintext: str) -> str:
    return hashlib.sha256(plaintext.encode("utf-8")).hexdigest()


def generate_api_token() -> Tuple[str, str, str]:
    """Generates (plaintext_token, display_prefix, sha256_hash)."""
    raw = f"oc_live_{secrets.token_urlsafe(30)}"
    prefix = raw[:14] + "..."
    return raw, prefix, hash_token(raw)


def _extract_bearer_or_key(request: Request, query_token: Optional[str] = None) -> Optional[str]:
    auth_header = request.headers.get("authorization") or ""
    if auth_header.lower().startswith("bearer "):
        tok = auth_header[7:].strip()
        if tok:
            return tok

    x_api_key = (request.headers.get("x-api-key") or "").strip()
    if x_api_key:
        return x_api_key

    if query_token and query_token.strip():
        return query_token.strip()

    return None


def require_api_token(required_scope: str = "read", allow_query_token: bool = False) -> Callable:
    """
    FastAPI dependency enforcing token-based authentication on external /api/v1/* routes.
    Accepts Authorization: Bearer <token>, X-API-Key: <token>, and optionally ?token=...
    Also supports optional OSINT_API_KEY env bootstrap token.
    """
    async def _dependency(
        request: Request,
        token: Optional[str] = Query(default=None, include_in_schema=allow_query_token),
    ) -> Dict[str, Any]:
        presented = _extract_bearer_or_key(request, token if allow_query_token else None)
        if not presented:
            raise HTTPException(
                status_code=401,
                detail="Missing API token. Provide 'Authorization: Bearer <token>' or 'X-API-Key: <token>'.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        # 1. Check optional bootstrap env token (OSINT_API_KEY)
        env_key = (os.getenv("OSINT_API_KEY") or "").strip()
        if env_key and hmac.compare_digest(presented, env_key):
            return {
                "id": "env_bootstrap",
                "name": "Environment Bootstrap Key (OSINT_API_KEY)",
                "token_prefix": env_key[:10] + "...",
                "scopes": list(VALID_SCOPES),
                "source": "env",
            }

        # 2. Check SQLite hashed tokens
        digest = hash_token(presented)
        rec = await db.find_api_token_by_hash(digest)
        if not rec or not hmac.compare_digest(rec["token_hash"], digest):
            raise HTTPException(
                status_code=401,
                detail="Invalid API token.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        if not rec.get("enabled"):
            raise HTTPException(status_code=403, detail="API token has been disabled or revoked.")

        expires_at = rec.get("expires_at")
        if expires_at:
            try:
                exp_dt = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if datetime.now(timezone.utc) >= exp_dt:
                    raise HTTPException(status_code=401, detail="API token has expired.")
            except HTTPException:
                raise
            except Exception:
                pass

        scopes = set(rec.get("scopes") or [])
        if "admin" not in scopes and required_scope not in scopes:
            raise HTTPException(
                status_code=403,
                detail=f"Token lacks required scope '{required_scope}'. Granted scopes: {sorted(scopes)}",
            )

        await db.record_token_usage(rec["id"])
        return {
            "id": rec["id"],
            "name": rec["name"],
            "token_prefix": rec["token_prefix"],
            "scopes": rec["scopes"],
            "request_count": rec["request_count"] + 1,
            "source": "database",
        }

    return _dependency


def extract_observables_from_webhook(payload: Any, max_items: int = 10) -> List[Tuple[str, str]]:
    """
    Flexibly extracts observables from inbound webhook JSON or text payloads.
    Priority:
      1. Explicit keys: observable, observables, ioc, iocs, indicator, indicators,
         ip, src_ip, dst_ip, source_ip, domain, host, hostname, url, email, hash, sha256, md5
      2. Regex fallback across serialized payload for URLs, emails, hashes, and public IPv4s
    """
    found: List[Tuple[str, str]] = []
    seen = set()

    def _add(raw_val: Any, forced_type: Optional[str] = None) -> None:
        if len(found) >= max_items:
            return
        if not isinstance(raw_val, str) or not raw_val.strip():
            return
        try:
            norm, otype = detect_observable(raw_val.strip(), forced_type)
            if otype == "ip" and not is_public_ip(norm):
                return
            key = (otype, norm)
            if key not in seen:
                seen.add(key)
                found.append((norm, otype))
        except ValueError:
            pass

    if isinstance(payload, dict):
        explicit_single = [
            ("observable", None), ("ioc", None), ("indicator", None), ("target", None), ("value", None),
            ("ip", "ip"), ("src_ip", "ip"), ("dst_ip", "ip"), ("source_ip", "ip"), ("client_ip", "ip"),
            ("domain", "domain"), ("host", "domain"), ("hostname", "domain"),
            ("url", "url"), ("email", "email"), ("sender", "email"),
            ("hash", "hash"), ("sha256", "hash"), ("sha1", "hash"), ("md5", "hash"),
        ]
        for key, ftype in explicit_single:
            val = payload.get(key)
            if isinstance(val, str):
                _add(val, ftype)
            elif isinstance(val, list):
                for item in val:
                    _add(item, ftype)

        for list_key in ("observables", "iocs", "indicators", "ips", "domains", "urls", "hashes"):
            vals = payload.get(list_key)
            if isinstance(vals, list):
                for item in vals:
                    if isinstance(item, str):
                        _add(item)
                    elif isinstance(item, dict) and "value" in item:
                        _add(item.get("value"), item.get("type"))

    # If no explicit fields matched, scan text representation for IOCs
    if not found:
        text = payload if isinstance(payload, str) else json.dumps(payload, default=str)
        for u in _URL_FIND_RE.findall(text):
            _add(u, "url")
        for e in _EMAIL_FIND_RE.findall(text):
            _add(e, "email")
        for h in _HASH_FIND_RE.findall(text):
            _add(h, "hash")
        for ip in _IPV4_FIND_RE.findall(text):
            _add(ip, "ip")

    return found[:max_items]


def _validate_webhook_url(url: str) -> None:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Webhook URL must be a valid http:// or https:// endpoint.")


def sign_webhook_payload(secret: str, body_bytes: bytes) -> str:
    mac = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return f"sha256={mac}"


async def deliver_webhook(
    url: str,
    event_name: str,
    payload: Dict[str, Any],
    secret: str = "",
    timeout: float = 8.0,
) -> Dict[str, Any]:
    """Delivers a signed JSON webhook POST request and returns delivery metadata."""
    _validate_webhook_url(url)
    delivery_id = f"dlv_{uuid.uuid4().hex[:12]}"
    envelope = {
        "event": event_name,
        "delivery_id": delivery_id,
        "timestamp": db.utc_now_iso(),
        "source": "osint-commander",
        "data": payload,
    }
    body_bytes = json.dumps(envelope, default=str).encode("utf-8")

    headers = {
        "Content-Type": "application/json",
        "User-Agent": "OSINT-Commander-Webhook/1.0",
        "X-OSINT-Event": event_name,
        "X-OSINT-Delivery": delivery_id,
    }
    if secret:
        headers["X-OSINT-Signature"] = sign_webhook_payload(secret, body_bytes)

    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            resp = await client.post(url, content=body_bytes, headers=headers)
            ok = 200 <= resp.status_code < 300
            return {
                "ok": ok,
                "status_code": resp.status_code,
                "delivery_id": delivery_id,
                "message": f"HTTP {resp.status_code} ({'OK' if ok else 'Failed'})",
            }
    except Exception as exc:
        return {
            "ok": False,
            "status_code": 0,
            "delivery_id": delivery_id,
            "message": f"Delivery error: {exc}",
        }


def build_compact_webhook_summary(record: Dict[str, Any]) -> Dict[str, Any]:
    """Produces a clean, SIEM/SOAR-friendly summary plus full node/risk details."""
    return {
        "investigation_id": record.get("id"),
        "observable": record.get("observable"),
        "observable_type": record.get("observable_type"),
        "defanged": record.get("defanged"),
        "risk_score": record.get("risk_score"),
        "risk_level": record.get("risk_level"),
        "verdict": record.get("verdict"),
        "risk_factors": record.get("risk_factors") or [],
        "stats": record.get("stats") or {},
        "duration_ms": record.get("duration_ms"),
        "created_at": record.get("created_at"),
        "nodes": record.get("nodes") or [],
        "edges": record.get("edges") or [],
    }


async def dispatch_outbound_webhooks(event_name: str, record: Dict[str, Any]) -> None:
    """Fires all enabled outbound webhooks matching the event and risk threshold."""
    try:
        hooks = await db.list_webhooks(mask_secret=False)
    except Exception:
        return

    risk_score = float(record.get("risk_score") or 0.0)
    payload = build_compact_webhook_summary(record)

    async def _send_one(hook: Dict[str, Any]) -> None:
        if not hook.get("enabled"):
            return
        if risk_score < float(hook.get("min_risk_score") or 0.0):
            return
        events = hook.get("events") or []
        if events and event_name not in events and "*" not in events:
            return
        res = await deliver_webhook(
            url=hook["url"],
            event_name=event_name,
            payload=payload,
            secret=hook.get("secret") or "",
        )
        await db.update_webhook(
            hook["id"],
            last_status=res["message"],
            last_triggered_at=db.utc_now_iso(),
        )

    tasks = [_send_one(h) for h in hooks if h.get("enabled")]
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)
