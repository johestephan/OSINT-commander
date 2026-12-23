"""
OSINT Commander — Tool-Chaining Orchestrator & Explainable Risk Engine
Executes concurrent enrichment providers and automatically pivots across
discovered child observables (IP -> PTR -> Domain -> DNS/TLS/WHOIS -> MX/A IPs)
with cycle prevention, depth control, caching, and live Redis event streaming.

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

import asyncio
import time
import uuid
from collections import deque
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import database as db
from cache import bus
from models import (
    classify_ip,
    defang_observable,
    detect_observable,
    extract_registrable_domain,
    get_hash_algorithm,
    is_public_ip,
)
from provider_registry import registry


def _compute_risk(nodes: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Explainable Risk Scoring Engine (inspired by HopTrace iRiSc).
    Aggregates risk signals across the root observable (1.0x weight) and
    chained observables (0.6x weight), deduplicating by (observable, key).
    """
    seen = set()
    factors: List[Dict[str, Any]] = []
    raw_score = 0.0

    for node in nodes:
        depth = node.get("depth", 0)
        multiplier = 1.0 if depth == 0 else 0.6
        obs_val = node.get("value", "")

        for pid, res in (node.get("results") or {}).items():
            for sig in res.get("risk_signals") or []:
                dedup_key = (obs_val, pid, sig.get("key", sig.get("label")))
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)

                base_pts = float(sig.get("score", 0.0))
                applied_pts = round(base_pts * multiplier, 1)
                raw_score += applied_pts

                factors.append({
                    "provider_id": pid,
                    "observable": obs_val,
                    "depth": depth,
                    "key": sig.get("key", "signal"),
                    "label": sig.get("label", "Risk Indicator"),
                    "severity": sig.get("severity", "medium"),
                    "base_score": base_pts,
                    "applied_score": applied_pts,
                    "detail": sig.get("detail", ""),
                })

    # Clamp between 0 and 100
    final_score = round(max(0.0, min(100.0, raw_score)), 1)

    if final_score >= 80.0:
        risk_level, verdict = "CRITICAL", "MALICIOUS"
    elif final_score >= 55.0:
        risk_level, verdict = "HIGH", "MALICIOUS"
    elif final_score >= 30.0:
        risk_level, verdict = "MEDIUM", "SUSPICIOUS"
    elif final_score >= 10.0:
        risk_level, verdict = "LOW", "INFORMATIONAL"
    else:
        risk_level, verdict = "CLEAN", "CLEAN"

    factors.sort(key=lambda x: abs(x["applied_score"]), reverse=True)
    return {
        "risk_score": final_score,
        "risk_level": risk_level,
        "verdict": verdict,
        "risk_factors": factors,
    }


async def get_effective_provider_configs() -> Dict[str, Dict[str, Any]]:
    """Merges catalog defaults with persisted SQLite overrides."""
    saved = await db.get_all_provider_configs_raw()
    effective: Dict[str, Dict[str, Any]] = {}

    for meta in registry.list_catalog_ordered():
        pid = meta["id"]
        if pid in saved:
            entry = saved[pid]
            effective[pid] = {
                "enabled": entry["enabled"],
                "mode": entry["mode"],
                "config": entry["config"],
                "updated_at": entry["updated_at"],
            }
        else:
            effective[pid] = {
                "enabled": bool(meta.get("default_enabled", False)),
                "mode": meta.get("default_mode", "auto"),
                "config": {},
                "updated_at": None,
            }
    return effective


def _is_provider_configured(meta: Dict[str, Any], cfg: Dict[str, Any]) -> bool:
    if not meta.get("requires_api_key"):
        return True
    key = str((cfg.get("config") or {}).get("api_key", "")).strip()
    return len(key) > 0


async def _execute_provider(
    inv_id: str,
    provider_id: str,
    obs_value: str,
    obs_type: str,
    provider_cfg: Dict[str, Any],
    ctx: Dict[str, Any],
    bypass_cache: bool,
    cache_ttl: int,
) -> Dict[str, Any]:
    provider = registry.get(provider_id)
    if not provider:
        return {"status": "error", "summary": f"Unknown provider {provider_id}", "data": {}, "discovered": [], "risk_signals": [], "cached": False, "duration_ms": 0}

    await bus.publish_event("step_started", {
        "investigation_id": inv_id,
        "provider_id": provider_id,
        "provider_name": provider.name,
        "observable": obs_value,
        "observable_type": obs_type,
    })

    t0 = time.perf_counter()

    # Check Redis cache
    if not bypass_cache and cache_ttl > 0:
        cached = await bus.get_cached(provider_id, obs_type, obs_value)
        if cached is not None:
            cached["cached"] = True
            cached["duration_ms"] = max(1, int((time.perf_counter() - t0) * 1000))
            await bus.publish_event("step_completed", {
                "investigation_id": inv_id,
                "provider_id": provider_id,
                "provider_name": provider.name,
                "observable": obs_value,
                "status": cached.get("status", "ok"),
                "summary": cached.get("summary", ""),
                "cached": True,
                "duration_ms": cached["duration_ms"],
                "discovered_count": len(cached.get("discovered") or []),
            })
            return cached

    try:
        res = await asyncio.wait_for(
            provider.enrich(obs_value, obs_type, provider_cfg.get("config") or {}, ctx),
            timeout=15.0,
        )
    except asyncio.TimeoutError:
        res = provider.error(f"{provider.name} timed out after 15s")
    except Exception as exc:
        res = provider.error(f"{provider.name} failed: {exc}")

    duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
    res["cached"] = False
    res["duration_ms"] = duration_ms
    res["provider_id"] = provider_id
    res["provider_name"] = provider.name

    # Cache successful or not_found results (do not cache transient errors)
    if res.get("status") in ("ok", "not_found") and cache_ttl > 0:
        ttl = min(cache_ttl, getattr(provider, "default_ttl", cache_ttl))
        await bus.set_cached(provider_id, obs_type, obs_value, res, ttl)

    await bus.publish_event("step_completed", {
        "investigation_id": inv_id,
        "provider_id": provider_id,
        "provider_name": provider.name,
        "observable": obs_value,
        "status": res.get("status", "ok"),
        "summary": res.get("summary", ""),
        "cached": False,
        "duration_ms": duration_ms,
        "discovered_count": len(res.get("discovered") or []),
    })
    return res


def _seed_structural_pivots(obs_value: str, obs_type: str) -> List[Dict[str, Any]]:
    """Immediate deterministic structural pivots (e.g., URL -> host domain/IP)."""
    pivots: List[Dict[str, Any]] = []
    if obs_type == "url":
        parsed = urlparse(obs_value)
        host = (parsed.hostname or "").strip().lower()
        if host:
            try:
                norm_val, norm_type = detect_observable(host)
                pivots.append({
                    "value": norm_val,
                    "type": norm_type,
                    "relation": "URL_HOST",
                    "reason": f"Host extracted from URL",
                    "same_depth": True,
                })
            except ValueError:
                pass
    elif obs_type == "domain":
        root_dom = extract_registrable_domain(obs_value)
        if root_dom and root_dom != obs_value:
            pivots.append({
                "value": root_dom,
                "type": "domain",
                "relation": "PARENT_DOMAIN",
                "reason": f"Registrable parent domain of {obs_value}",
            })
    return pivots


async def run_investigation(
    raw_observable: str,
    forced_type: Optional[str] = None,
    max_depth: int = 2,
    active_probing: bool = True,
    bypass_cache: bool = False,
    only_providers: Optional[List[str]] = None,
    investigation_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Executes a full chained OSINT investigation with concurrent providers and DAG expansion.
    """
    norm_value, obs_type = detect_observable(raw_observable, forced_type)
    inv_id = investigation_id or f"inv_{uuid.uuid4().hex[:12]}"
    t_start = time.perf_counter()

    settings = await db.get_system_settings()
    cache_ttl = int(settings.get("cache_ttl_seconds", 1800))
    max_nodes = int(settings.get("max_chain_nodes", 10))
    effective_configs = await get_effective_provider_configs()
    catalog_map = {m["id"]: m for m in registry.list_catalog_ordered()}

    await bus.publish_event("investigation_started", {
        "investigation_id": inv_id,
        "observable": norm_value,
        "observable_type": obs_type,
        "max_depth": max_depth,
    })

    # Queue entries: (value, type, depth, parent_node_id, relation, reason)
    queue: deque = deque()
    queue.append((norm_value, obs_type, 0, None, "ROOT", "Submitted observable"))

    visited: Dict[Tuple[str, str], str] = {}
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    providers_executed = 0
    cache_hits = 0

    while queue and len(nodes) < max_nodes:
        cur_val, cur_type, depth, parent_id, relation, reason = queue.popleft()
        key = (cur_type, cur_val)
        if key in visited:
            # Record edge even if already visited (graph cross-link)
            if parent_id and parent_id != visited[key]:
                edges.append({
                    "from": parent_id,
                    "to": visited[key],
                    "relation": relation,
                    "reason": reason,
                })
            continue

        node_id = f"n_{len(nodes)}"
        visited[key] = node_id

        if parent_id:
            edges.append({
                "from": parent_id,
                "to": node_id,
                "relation": relation,
                "reason": reason,
            })

        # Metadata for this observable node
        node_meta: Dict[str, Any] = {}
        if cur_type == "ip":
            node_meta = classify_ip(cur_val)
        elif cur_type == "hash":
            node_meta = {"algorithm": get_hash_algorithm(cur_val)}
        elif cur_type == "url":
            p = urlparse(cur_val)
            node_meta = {"scheme": p.scheme, "host": p.hostname, "path": p.path or "/"}

        # Determine eligible providers for this node
        selected_pids: List[str] = []
        for pid, meta in catalog_map.items():
            if cur_type not in meta.get("supported_types", []):
                continue
            cfg = effective_configs.get(pid, {})
            if only_providers is not None:
                if pid not in only_providers:
                    continue
            else:
                if not cfg.get("enabled"):
                    continue
                if cfg.get("mode") != "auto":
                    continue
            if not _is_provider_configured(meta, cfg):
                continue
            if meta.get("is_active_probe") and not active_probing:
                continue
            # For deeper chained nodes (depth >= 1), skip expensive 3rd-party quota providers
            # unless it's a direct structural pivot from URL/Email at depth 0->1
            if depth >= 1 and meta.get("category") == "third_party" and relation not in ("URL_HOST", "EMAIL_DOMAIN"):
                continue
            selected_pids.append(pid)

        ctx = {
            "depth": depth,
            "active_probing": active_probing,
            "is_public_ip": is_public_ip(cur_val) if cur_type == "ip" else True,
            "root_observable": norm_value,
            "root_type": obs_type,
            "network": settings,
        }

        tasks = [
            _execute_provider(
                inv_id=inv_id,
                provider_id=pid,
                obs_value=cur_val,
                obs_type=cur_type,
                provider_cfg=effective_configs[pid],
                ctx=ctx,
                bypass_cache=bypass_cache,
                cache_ttl=cache_ttl,
            )
            for pid in selected_pids
        ]
        results_list = await asyncio.gather(*tasks) if tasks else []

        node_results: Dict[str, Any] = {}
        discovered_all: List[Dict[str, Any]] = list(_seed_structural_pivots(cur_val, cur_type))

        for pid, res in zip(selected_pids, results_list):
            node_results[pid] = res
            providers_executed += 1
            if res.get("cached"):
                cache_hits += 1
            for item in res.get("discovered") or []:
                discovered_all.append(item)

        node_record = {
            "id": node_id,
            "value": cur_val,
            "type": cur_type,
            "defanged": defang_observable(cur_val, cur_type),
            "depth": depth,
            "relation": relation,
            "reason": reason,
            "meta": node_meta,
            "results": node_results,
            "discovered": discovered_all,
        }
        nodes.append(node_record)

        # Chain expansion! Prioritize direct authoritative pivots over generic passive hostnames
        pivot_priority = {
            "URL_HOST": 0,
            "EMAIL_DOMAIN": 0,
            "PTR_DOMAIN": 1,
            "TLS_SAN": 2,
            "DNS_A": 2,
            "PARENT_DOMAIN": 3,
            "ABUSEIPDB_DOMAIN": 4,
            "SHODAN_DOMAIN": 4,
            "IPINFO_HOSTNAME": 4,
            "PASSIVE_HOSTNAME": 5,
        }
        discovered_all.sort(key=lambda d: pivot_priority.get(d.get("relation", ""), 9))

        next_depth_allowed = depth + 1 < max_depth
        added_from_this_node = 0
        per_node_branch_cap = 4

        for disc in discovered_all:
            d_val = str(disc.get("value", "")).strip()
            d_type = disc.get("type")
            d_rel = disc.get("relation", "RELATED")
            d_reason = disc.get("reason", "Discovered during enrichment")
            same_depth = bool(disc.get("same_depth", False))
            target_depth = depth if same_depth else depth + 1

            if not d_val or not d_type:
                continue
            try:
                norm_d_val, norm_d_type = detect_observable(d_val, d_type)
            except ValueError:
                continue

            # Skip private IPs from deep expansion (keep as leaf info if needed)
            if norm_d_type == "ip" and not is_public_ip(norm_d_val):
                continue

            if (norm_d_type, norm_d_val) in visited:
                if visited[(norm_d_type, norm_d_val)] != node_id:
                    edges.append({
                        "from": node_id,
                        "to": visited[(norm_d_type, norm_d_val)],
                        "relation": d_rel,
                        "reason": d_reason,
                    })
                continue

            if (same_depth or next_depth_allowed) and added_from_this_node < per_node_branch_cap:
                if len(nodes) + len(queue) < max_nodes:
                    queue.append((norm_d_val, norm_d_type, target_depth, node_id, d_rel, d_reason))
                    added_from_this_node += 1
                    await bus.publish_event("observable_discovered", {
                        "investigation_id": inv_id,
                        "from": cur_val,
                        "to": norm_d_val,
                        "type": norm_d_type,
                        "relation": d_rel,
                        "depth": target_depth,
                    })

    # Compute on-demand providers available for root observable
    on_demand_available = []
    for pid, meta in catalog_map.items():
        if obs_type not in meta.get("supported_types", []):
            continue
        cfg = effective_configs.get(pid, {})
        if meta.get("category") == "third_party":
            on_demand_available.append({
                "id": pid,
                "name": meta["name"],
                "icon": meta["icon"],
                "configured": _is_provider_configured(meta, cfg),
                "enabled": bool(cfg.get("enabled")),
                "mode": cfg.get("mode", "auto"),
                "already_ran": pid in (nodes[0]["results"] if nodes else {}),
            })

    risk = _compute_risk(nodes)
    duration_ms = max(1, int((time.perf_counter() - t_start) * 1000))

    record = {
        "id": inv_id,
        "observable": norm_value,
        "observable_type": obs_type,
        "defanged": defang_observable(norm_value, obs_type),
        "status": "completed",
        "chain_depth": max_depth,
        "active_probing": active_probing,
        "risk_score": risk["risk_score"],
        "risk_level": risk["risk_level"],
        "verdict": risk["verdict"],
        "risk_factors": risk["risk_factors"],
        "nodes": nodes,
        "edges": edges,
        "on_demand_providers": on_demand_available,
        "stats": {
            "nodes_enriched": len(nodes),
            "edges_linked": len(edges),
            "providers_executed": providers_executed,
            "cache_hits": cache_hits,
        },
        "duration_ms": duration_ms,
    }

    await db.save_investigation(record)

    await bus.publish_event("investigation_completed", {
        "investigation_id": inv_id,
        "observable": norm_value,
        "observable_type": obs_type,
        "risk_score": record["risk_score"],
        "risk_level": record["risk_level"],
        "verdict": record["verdict"],
        "duration_ms": duration_ms,
        "nodes_enriched": len(nodes),
    })

    # Fire configured outbound webhooks in the background without blocking caller
    from auth_webhooks import dispatch_outbound_webhooks
    asyncio.create_task(dispatch_outbound_webhooks("investigation.completed", record))

    return record


async def run_on_demand_provider(
    inv_id: str,
    provider_id: str,
    target_observable: Optional[str] = None,
    bypass_cache: bool = True,
) -> Dict[str, Any]:
    """
    Runs a single 3rd-party or sovereign provider on-demand against an existing investigation
    (for example, clicking 'Enrich with VirusTotal' on an investigation report).
    """
    record = await db.get_investigation(inv_id)
    if not record:
        raise KeyError(f"Investigation '{inv_id}' not found")

    provider = registry.get(provider_id)
    if not provider:
        raise ValueError(f"Provider '{provider_id}' does not exist")

    effective_configs = await get_effective_provider_configs()
    meta = {m["id"]: m for m in registry.list_catalog_ordered()}.get(provider_id, {})
    cfg = effective_configs.get(provider_id, {})

    if not _is_provider_configured(meta, cfg):
        raise ValueError(f"{provider.name} requires an API key. Configure it under 3rd-Party Integrations first.")

    # Select target node (defaults to root node)
    nodes = record.get("nodes") or []
    target_node = None
    if target_observable:
        for n in nodes:
            if n["value"] == target_observable:
                target_node = n
                break
    if not target_node and nodes:
        target_node = nodes[0]
    if not target_node:
        raise ValueError("Investigation has no observable nodes")

    if target_node["type"] not in meta.get("supported_types", provider.supported_types):
        raise ValueError(f"{provider.name} does not support observable type '{target_node['type']}'")

    settings = await db.get_system_settings()
    cache_ttl = int(settings.get("cache_ttl_seconds", 1800))

    ctx = {
        "depth": target_node.get("depth", 0),
        "active_probing": True,
        "is_public_ip": is_public_ip(target_node["value"]) if target_node["type"] == "ip" else True,
        "root_observable": record["observable"],
        "root_type": record["observable_type"],
        "network": settings,
    }

    res = await _execute_provider(
        inv_id=inv_id,
        provider_id=provider_id,
        obs_value=target_node["value"],
        obs_type=target_node["type"],
        provider_cfg=cfg,
        ctx=ctx,
        bypass_cache=bypass_cache,
        cache_ttl=cache_ttl,
    )

    target_node.setdefault("results", {})[provider_id] = res
    record.setdefault("stats", {})["providers_executed"] = (
        record.get("stats", {}).get("providers_executed", 0) + 1
    )

    # Refresh on_demand status flags
    for od in record.get("on_demand_providers") or []:
        if od["id"] == provider_id:
            od["already_ran"] = True

    # Recalculate explainable risk score
    risk = _compute_risk(nodes)
    record["risk_score"] = risk["risk_score"]
    record["risk_level"] = risk["risk_level"]
    record["verdict"] = risk["verdict"]
    record["risk_factors"] = risk["risk_factors"]

    await db.save_investigation(record)
    return record
