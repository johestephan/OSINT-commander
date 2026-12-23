"""
OSINT Commander — FastAPI Engine Service
Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

import asyncio
import os
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

import database as db
from auth_webhooks import (
    VALID_SCOPES,
    build_compact_webhook_summary,
    deliver_webhook,
    dispatch_outbound_webhooks,
    extract_observables_from_webhook,
    generate_api_token,
    require_api_token,
)
from cache import bus
from models import (
    DnsTestRequest,
    ExternalBatchEnrichRequest,
    ExternalEnrichRequest,
    InvestigateRequest,
    OnDemandEnrichRequest,
    ProviderConfigUpdate,
    ProviderTestRequest,
    SystemSettingsUpdate,
    TokenCreateRequest,
    TokenToggleRequest,
    WebhookCreateRequest,
    WebhookUpdateRequest,
    WhoisTestRequest,
    detect_observable,
)
from net_config import test_dns_server, test_whois_server
from orchestrator import (
    get_effective_provider_configs,
    run_investigation,
    run_on_demand_provider,
)
from provider_registry import registry


@asynccontextmanager
async def lifespan(app: FastAPI):
    await db.init_db()
    await bus.connect()
    print(f"[Engine] OSINT Commander Engine ready with {len(registry.providers)} providers.")
    yield
    await bus.close()


app = FastAPI(
    title="OSINT Commander Engine",
    version="1.0.0",
    description="Podman-native modular OSINT enrichment & tool-chaining engine.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
async def health() -> Dict[str, Any]:
    redis_health = await bus.health()
    db_stats = await db.get_db_stats()
    effective = await get_effective_provider_configs()
    catalog = registry.list_catalog_ordered()

    enabled_sovereign = sum(
        1 for m in catalog if m["category"] == "sovereign" and effective.get(m["id"], {}).get("enabled")
    )
    configured_3p = sum(
        1
        for m in catalog
        if m["category"] == "third_party"
        and bool(str((effective.get(m["id"], {}).get("config") or {}).get("api_key", "")).strip())
    )

    tokens = await db.list_api_tokens()
    webhooks = await db.list_webhooks()
    active_tokens = sum(1 for t in tokens if t["enabled"])
    has_env_key = bool((os.getenv("OSINT_API_KEY") or "").strip())

    return {
        "status": "ok",
        "service": "osint-commander-engine",
        "version": "1.0.0",
        "redis": redis_health,
        "storage": db_stats,
        "providers": {
            "total": len(catalog),
            "sovereign_enabled": enabled_sovereign,
            "third_party_configured": configured_3p,
        },
        "external_api": {
            "active_tokens": active_tokens + (1 if has_env_key else 0),
            "env_bootstrap_key_set": has_env_key,
            "outbound_webhooks": sum(1 for w in webhooks if w["enabled"]),
        },
    }


@app.get("/api/detect")
async def detect_type(q: str = Query(..., min_length=1)) -> Dict[str, Any]:
    try:
        val, obs_type = detect_observable(q)
        return {"valid": True, "observable": val, "observable_type": obs_type}
    except ValueError as exc:
        return {"valid": False, "error": str(exc)}


@app.post("/api/investigate")
async def create_investigation(req: InvestigateRequest) -> Dict[str, Any]:
    try:
        result = await run_investigation(
            raw_observable=req.observable,
            forced_type=req.observable_type,
            max_depth=req.max_depth,
            active_probing=req.active_probing,
            bypass_cache=req.bypass_cache,
            only_providers=req.providers,
        )
        return result
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Enrichment failed: {exc}")


@app.get("/api/investigations")
async def get_investigations(
    limit: int = Query(default=50, ge=1, le=200),
    search: str = Query(default=""),
    obs_type: str = Query(default=""),
) -> Dict[str, Any]:
    items = await db.list_investigations(limit=limit, search=search, obs_type=obs_type)
    stats = await db.get_db_stats()
    return {"items": items, "stats": stats}


@app.get("/api/investigations/{inv_id}")
async def get_investigation_detail(inv_id: str) -> Dict[str, Any]:
    record = await db.get_investigation(inv_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return record


@app.post("/api/investigations/{inv_id}/enrich")
async def on_demand_enrich(inv_id: str, req: OnDemandEnrichRequest) -> Dict[str, Any]:
    try:
        updated = await run_on_demand_provider(
            inv_id=inv_id,
            provider_id=req.provider_id,
            target_observable=req.observable,
            bypass_cache=req.bypass_cache,
        )
        return updated
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"On-demand enrichment error: {exc}")


@app.delete("/api/investigations/{inv_id}")
async def remove_investigation(inv_id: str) -> Dict[str, Any]:
    deleted = await db.delete_investigation(inv_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return {"deleted": True, "id": inv_id}


# --- Provider & 3rd-Party Configuration APIs ---

@app.get("/api/providers")
async def list_providers() -> Dict[str, Any]:
    effective = await get_effective_provider_configs()
    items = []
    for meta in registry.list_catalog_ordered():
        pid = meta["id"]
        cfg_entry = effective.get(pid, {})
        secret_fields = registry.get_secret_fields(pid)
        raw_cfg = cfg_entry.get("config") or {}

        has_api_key = True
        if meta.get("requires_api_key"):
            has_api_key = bool(str(raw_cfg.get("api_key", "")).strip())

        items.append({
            **meta,
            "enabled": bool(cfg_entry.get("enabled", False)),
            "mode": cfg_entry.get("mode", meta.get("default_mode", "auto")),
            "configured": has_api_key,
            "config": db.mask_config(raw_cfg, secret_fields),
            "updated_at": cfg_entry.get("updated_at"),
        })
    return {"providers": items}


@app.put("/api/providers/{provider_id}")
async def update_provider(provider_id: str, req: ProviderConfigUpdate) -> Dict[str, Any]:
    if not registry.get(provider_id):
        raise HTTPException(status_code=404, detail=f"Unknown provider '{provider_id}'")

    secret_fields = registry.get_secret_fields(provider_id)
    saved = await db.save_provider_config(
        provider_id=provider_id,
        enabled=req.enabled,
        mode=req.mode,
        incoming_config=req.config,
        secret_fields=secret_fields,
    )
    meta = registry.get_catalog_entry(provider_id)
    has_api_key = (
        bool(str(saved["config"].get("api_key", "")).strip())
        if meta.get("requires_api_key")
        else True
    )
    return {
        "id": provider_id,
        "enabled": saved["enabled"],
        "mode": saved["mode"],
        "configured": has_api_key,
        "config": db.mask_config(saved["config"], secret_fields),
        "updated_at": saved["updated_at"],
    }


@app.post("/api/providers/{provider_id}/test")
async def test_provider(provider_id: str, req: ProviderTestRequest) -> Dict[str, Any]:
    provider = registry.get(provider_id)
    if not provider:
        raise HTTPException(status_code=404, detail=f"Unknown provider '{provider_id}'")

    # Merge incoming unsaved fields with already-persisted secrets so "Test" works both
    # before and after clicking Save!
    existing = await db.get_provider_config_raw(provider_id)
    merged = dict(existing["config"]) if existing else {}
    secret_fields = registry.get_secret_fields(provider_id)

    for k, v in (req.config or {}).items():
        if k in secret_fields:
            if v and not str(v).startswith(db.SECRET_MASK) and v != "__CLEAR__":
                merged[k] = str(v).strip()
        else:
            merged[k] = v

    try:
        result = await provider.test_connection(merged)
        return result
    except Exception as exc:
        return {"ok": False, "message": f"Connection test error: {exc}"}


# --- System Settings & Cache ---

@app.get("/api/settings")
async def get_settings() -> Dict[str, Any]:
    return await db.get_system_settings()


@app.put("/api/settings")
async def put_settings(req: SystemSettingsUpdate) -> Dict[str, Any]:
    data = req.model_dump()
    data["custom_dns_servers"] = [s.strip() for s in data.get("custom_dns_servers", []) if s.strip()]
    data["custom_dnsbl_zones"] = [z.strip().lower().strip(".") for z in data.get("custom_dnsbl_zones", []) if z.strip()]
    data["custom_whois_server"] = (data.get("custom_whois_server") or "").strip()
    data["custom_rdap_url"] = (data.get("custom_rdap_url") or "https://rdap.org").strip().rstrip("/") or "https://rdap.org"
    data["http_proxy"] = (data.get("http_proxy") or "").strip()
    clean_tlds: Dict[str, str] = {}
    for k, v in (data.get("whois_tld_overrides") or {}).items():
        ck = str(k).strip().lower().lstrip(".")
        cv = str(v).strip()
        if ck and cv:
            clean_tlds[ck] = cv
    data["whois_tld_overrides"] = clean_tlds
    return await db.update_system_settings(data)


@app.post("/api/settings/test-dns")
async def api_test_dns(req: DnsTestRequest) -> Dict[str, Any]:
    return await test_dns_server(req.server, req.query, req.rdtype)


@app.post("/api/settings/test-whois")
async def api_test_whois(req: WhoisTestRequest) -> Dict[str, Any]:
    return await test_whois_server(req.server, req.query)


@app.post("/api/cache/flush")
async def flush_cache() -> Dict[str, Any]:
    deleted = await bus.flush_cache()
    return {"flushed": True, "deleted_keys": deleted}


# =============================================================================
# COCKPIT ADMIN: API TOKENS & OUTBOUND WEBHOOKS MANAGEMENT
# =============================================================================

@app.get("/api/tokens")
async def list_tokens() -> Dict[str, Any]:
    items = await db.list_api_tokens()
    return {
        "tokens": items,
        "env_bootstrap_key_set": bool((os.getenv("OSINT_API_KEY") or "").strip()),
        "valid_scopes": list(VALID_SCOPES),
    }


@app.post("/api/tokens")
async def create_token(req: TokenCreateRequest) -> Dict[str, Any]:
    scopes = [s for s in req.scopes if s in VALID_SCOPES]
    if not scopes:
        raise HTTPException(status_code=400, detail=f"Select at least one valid scope: {', '.join(VALID_SCOPES)}")

    plaintext, prefix, digest = generate_api_token()
    token_id = f"tok_{uuid.uuid4().hex[:12]}"
    expires_at = None
    if req.expires_in_days:
        expires_at = (datetime.now(timezone.utc) + timedelta(days=req.expires_in_days)).isoformat()

    created = await db.create_api_token(
        token_id=token_id,
        name=req.name,
        token_prefix=prefix,
        token_hash=digest,
        scopes=scopes,
        expires_at=expires_at,
    )
    # Plaintext token is returned ONLY ONCE at creation time
    return {**created, "token": plaintext}


@app.patch("/api/tokens/{token_id}")
async def update_token_status(token_id: str, req: TokenToggleRequest) -> Dict[str, Any]:
    updated = await db.toggle_api_token(token_id, req.enabled)
    if not updated:
        raise HTTPException(status_code=404, detail="API token not found")
    return {"id": token_id, "enabled": req.enabled}


@app.delete("/api/tokens/{token_id}")
async def revoke_token(token_id: str) -> Dict[str, Any]:
    deleted = await db.delete_api_token(token_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="API token not found")
    return {"deleted": True, "id": token_id}


@app.get("/api/webhooks")
async def get_webhooks() -> Dict[str, Any]:
    return {"webhooks": await db.list_webhooks(mask_secret=True)}


@app.post("/api/webhooks")
async def add_webhook(req: WebhookCreateRequest) -> Dict[str, Any]:
    if not req.url.strip().lower().startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="Webhook URL must start with http:// or https://")
    webhook_id = f"wh_{uuid.uuid4().hex[:12]}"
    return await db.create_webhook(
        webhook_id=webhook_id,
        name=req.name,
        url=req.url,
        secret=req.secret,
        min_risk_score=req.min_risk_score,
        events=req.events or ["investigation.completed", "webhook.completed"],
        enabled=req.enabled,
    )


@app.patch("/api/webhooks/{webhook_id}")
async def patch_webhook(webhook_id: str, req: WebhookUpdateRequest) -> Dict[str, Any]:
    ok = await db.update_webhook(
        webhook_id=webhook_id,
        enabled=req.enabled,
        min_risk_score=req.min_risk_score,
    )
    if not ok:
        raise HTTPException(status_code=404, detail="Webhook not found")
    return await db.get_webhook(webhook_id, mask_secret=True)


@app.post("/api/webhooks/{webhook_id}/test")
async def test_webhook(webhook_id: str) -> Dict[str, Any]:
    hook = await db.get_webhook(webhook_id, mask_secret=False)
    if not hook:
        raise HTTPException(status_code=404, detail="Webhook not found")
    sample = {
        "investigation_id": "inv_test_sample",
        "observable": "1.1.1.1",
        "observable_type": "ip",
        "defanged": "1[.]1[.]1[.]1",
        "risk_score": 0.0,
        "risk_level": "CLEAN",
        "verdict": "CLEAN",
        "message": "OSINT Commander webhook connectivity verification",
    }
    res = await deliver_webhook(
        url=hook["url"],
        event_name="webhook.test",
        payload=sample,
        secret=hook.get("secret") or "",
    )
    await db.update_webhook(webhook_id, last_status=res["message"], last_triggered_at=db.utc_now_iso())
    return res


@app.delete("/api/webhooks/{webhook_id}")
async def remove_webhook(webhook_id: str) -> Dict[str, Any]:
    deleted = await db.delete_webhook(webhook_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Webhook not found")
    return {"deleted": True, "id": webhook_id}


# =============================================================================
# EXTERNAL TOKEN-AUTHENTICATED REST API & INBOUND WEBHOOKS (/api/v1/*)
# Authenticate via: Authorization: Bearer <token>  OR  X-API-Key: <token>
# =============================================================================

@app.get("/api/v1/whoami")
async def v1_whoami(auth: Dict[str, Any] = Depends(require_api_token("read"))) -> Dict[str, Any]:
    return {"authenticated": True, "token": auth}


@app.get("/api/v1/health")
async def v1_health(auth: Dict[str, Any] = Depends(require_api_token("read"))) -> Dict[str, Any]:
    h = await health()
    return {**h, "authenticated_as": auth["name"]}


@app.post("/api/v1/enrich")
@app.post("/api/v1/investigate")
async def v1_enrich(
    req: ExternalEnrichRequest,
    auth: Dict[str, Any] = Depends(require_api_token("investigate")),
):
    try:
        norm_val, obs_type = detect_observable(req.observable, req.observable_type)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if req.async_mode or req.callback_url:
        if req.callback_url and not req.callback_url.strip().lower().startswith(("http://", "https://")):
            raise HTTPException(status_code=400, detail="callback_url must start with http:// or https://")

        inv_id = f"inv_{uuid.uuid4().hex[:12]}"

        async def _run_and_callback():
            try:
                record = await run_investigation(
                    raw_observable=norm_val,
                    forced_type=obs_type,
                    max_depth=req.max_depth,
                    active_probing=req.active_probing,
                    bypass_cache=req.bypass_cache,
                    only_providers=req.providers,
                    investigation_id=inv_id,
                )
                if req.callback_url:
                    await deliver_webhook(
                        url=req.callback_url,
                        event_name="enrichment.completed",
                        payload=build_compact_webhook_summary(record),
                        secret=req.callback_secret or "",
                    )
            except Exception as exc:
                print(f"[v1_enrich async] Error on {inv_id}: {exc}")

        asyncio.create_task(_run_and_callback())
        return JSONResponse(
            status_code=202,
            content={
                "status": "accepted",
                "investigation_id": inv_id,
                "observable": norm_val,
                "observable_type": obs_type,
                "callback_url": req.callback_url,
                "poll_url": f"/api/v1/investigations/{inv_id}",
            },
        )

    record = await run_investigation(
        raw_observable=norm_val,
        forced_type=obs_type,
        max_depth=req.max_depth,
        active_probing=req.active_probing,
        bypass_cache=req.bypass_cache,
        only_providers=req.providers,
    )
    return record


@app.post("/api/v1/enrich/batch")
async def v1_enrich_batch(
    req: ExternalBatchEnrichRequest,
    auth: Dict[str, Any] = Depends(require_api_token("investigate")),
):
    validated = []
    for raw in req.observables:
        try:
            validated.append(detect_observable(raw))
        except ValueError:
            pass
    if not validated:
        raise HTTPException(status_code=400, detail="No valid observables found in batch request.")

    async def _run_batch() -> List[Dict[str, Any]]:
        results = await asyncio.gather(
            *[
                run_investigation(
                    raw_observable=val,
                    forced_type=otype,
                    max_depth=req.max_depth,
                    active_probing=req.active_probing,
                    bypass_cache=req.bypass_cache,
                )
                for val, otype in validated
            ],
            return_exceptions=True,
        )
        out = []
        for (val, otype), r in zip(validated, results):
            if isinstance(r, Exception):
                out.append({"observable": val, "observable_type": otype, "error": str(r)})
            else:
                out.append(r)
        if req.callback_url:
            await deliver_webhook(
                url=req.callback_url,
                event_name="batch.completed",
                payload={"count": len(out), "results": [build_compact_webhook_summary(x) if "id" in x else x for x in out]},
                secret=req.callback_secret or "",
            )
        return out

    if req.async_mode or req.callback_url:
        job_id = f"batch_{uuid.uuid4().hex[:10]}"
        asyncio.create_task(_run_batch())
        return JSONResponse(
            status_code=202,
            content={
                "status": "accepted",
                "job_id": job_id,
                "queued_count": len(validated),
                "observables": [{"observable": v, "type": t} for v, t in validated],
                "callback_url": req.callback_url,
            },
        )

    results = await _run_batch()
    return {"count": len(results), "results": results}


@app.get("/api/v1/investigations")
async def v1_list_investigations(
    limit: int = Query(default=50, ge=1, le=200),
    search: str = Query(default=""),
    obs_type: str = Query(default=""),
    auth: Dict[str, Any] = Depends(require_api_token("read")),
) -> Dict[str, Any]:
    items = await db.list_investigations(limit=limit, search=search, obs_type=obs_type)
    return {"count": len(items), "items": items}


@app.get("/api/v1/investigations/{inv_id}")
async def v1_get_investigation(
    inv_id: str,
    auth: Dict[str, Any] = Depends(require_api_token("read")),
) -> Dict[str, Any]:
    record = await db.get_investigation(inv_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return record


@app.post("/api/v1/investigations/{inv_id}/enrich")
async def v1_ondemand_enrich(
    inv_id: str,
    req: OnDemandEnrichRequest,
    auth: Dict[str, Any] = Depends(require_api_token("investigate")),
) -> Dict[str, Any]:
    try:
        return await run_on_demand_provider(
            inv_id=inv_id,
            provider_id=req.provider_id,
            target_observable=req.observable,
            bypass_cache=req.bypass_cache,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/v1/webhook/ingest")
async def v1_webhook_ingest(
    request: Request,
    max_depth: int = Query(default=2, ge=1, le=3),
    active_probing: bool = Query(default=True),
    async_mode: bool = Query(default=False, alias="async"),
    callback_url: Optional[str] = Query(default=None),
    auth: Dict[str, Any] = Depends(require_api_token("webhook", allow_query_token=True)),
):
    """
    Universal Inbound Webhook endpoint for SIEMs, SOARs, n8n, Wazuh, Alertmanager, etc.
    Accepts JSON or raw text, extracts explicit or embedded IOCs, chains OSINT tools,
    and returns enriched JSON synchronously (default) or delivers to callback_url asynchronously.
    """
    content_type = (request.headers.get("content-type") or "").lower()
    raw_body = await request.body()
    payload: Any = {}

    if "application/json" in content_type or raw_body.strip().startswith((b"{", b"[")):
        try:
            payload = await request.json()
        except Exception:
            payload = raw_body.decode("utf-8", errors="replace")
    else:
        payload = raw_body.decode("utf-8", errors="replace")

    if isinstance(payload, dict):
        callback_url = callback_url or payload.get("callback_url")
        callback_secret = payload.get("callback_secret") or ""
        if "async" in payload:
            async_mode = bool(payload.get("async"))
        if "max_depth" in payload:
            max_depth = max(1, min(3, int(payload.get("max_depth") or 2)))
    else:
        callback_secret = ""

    extracted = extract_observables_from_webhook(payload, max_items=10)
    if not extracted:
        raise HTTPException(
            status_code=400,
            detail="No public IP, domain, URL, email, or hash could be extracted from the webhook payload.",
        )

    async def _process_webhook() -> List[Dict[str, Any]]:
        results = await asyncio.gather(
            *[
                run_investigation(
                    raw_observable=val,
                    forced_type=otype,
                    max_depth=max_depth,
                    active_probing=active_probing,
                )
                for val, otype in extracted
            ],
            return_exceptions=True,
        )
        enriched = []
        for (val, otype), r in zip(extracted, results):
            if isinstance(r, Exception):
                enriched.append({"observable": val, "observable_type": otype, "error": str(r)})
            else:
                enriched.append(build_compact_webhook_summary(r))
                asyncio.create_task(dispatch_outbound_webhooks("webhook.completed", r))

        if callback_url:
            await deliver_webhook(
                url=callback_url,
                event_name="webhook.completed",
                payload={"count": len(enriched), "results": enriched},
                secret=callback_secret,
            )
        return enriched

    if async_mode or callback_url:
        job_id = f"whjob_{uuid.uuid4().hex[:10]}"
        asyncio.create_task(_process_webhook())
        return JSONResponse(
            status_code=202,
            content={
                "status": "accepted",
                "job_id": job_id,
                "extracted_count": len(extracted),
                "extracted": [{"observable": v, "type": t} for v, t in extracted],
                "callback_url": callback_url,
            },
        )

    enriched = await _process_webhook()
    return {
        "status": "completed",
        "authenticated_as": auth["name"],
        "extracted_count": len(enriched),
        "results": enriched,
    }
