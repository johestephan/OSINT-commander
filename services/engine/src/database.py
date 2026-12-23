"""
OSINT Commander — Async SQLite Persistence Layer
Stores investigation records, provider API configurations, and system settings.

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import aiosqlite

SQLITE_PATH = os.getenv("SQLITE_PATH", "/data/osint_commander.db")
SECRET_MASK = "••••••••"

DEFAULT_SYSTEM_SETTINGS = {
    "default_max_depth": 2,
    "active_probing_enabled": True,
    "cache_ttl_seconds": int(os.getenv("DEFAULT_CACHE_TTL", "1800")),
    "max_chain_nodes": 10,
    # Custom Resolvers & Network Overrides (Pi-hole, custom DNS/WHOIS/RDAP/DNSBL/Proxy)
    "custom_dns_servers": [],
    "dns_fallback_enabled": True,
    "dns_timeout_seconds": 3.5,
    "allow_private_dns_ptr": False,
    "custom_whois_server": "",
    "whois_tld_overrides": {},
    "custom_rdap_url": "https://rdap.org",
    "prefer_cli_whois": False,
    "custom_dnsbl_zones": [],
    "http_proxy": "",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


async def init_db() -> None:
    os.makedirs(os.path.dirname(SQLITE_PATH) or ".", exist_ok=True)
    async with aiosqlite.connect(SQLITE_PATH) as db:
        await db.execute("PRAGMA journal_mode=WAL;")
        await db.execute("PRAGMA synchronous=NORMAL;")

        await db.execute("""
            CREATE TABLE IF NOT EXISTS provider_configs (
                provider_id TEXT PRIMARY KEY,
                enabled INTEGER NOT NULL DEFAULT 0,
                mode TEXT NOT NULL DEFAULT 'auto',
                config_json TEXT NOT NULL DEFAULT '{}',
                updated_at TEXT NOT NULL
            )
        """)

        await db.execute("""
            CREATE TABLE IF NOT EXISTS system_settings (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)

        await db.execute("""
            CREATE TABLE IF NOT EXISTS investigations (
                id TEXT PRIMARY KEY,
                observable TEXT NOT NULL,
                observable_type TEXT NOT NULL,
                defanged TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'completed',
                risk_score REAL NOT NULL DEFAULT 0.0,
                risk_level TEXT NOT NULL DEFAULT 'CLEAN',
                verdict TEXT NOT NULL DEFAULT 'CLEAN',
                chain_depth INTEGER NOT NULL DEFAULT 1,
                node_count INTEGER NOT NULL DEFAULT 1,
                provider_count INTEGER NOT NULL DEFAULT 0,
                duration_ms INTEGER NOT NULL DEFAULT 0,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)

        await db.execute("""
            CREATE INDEX IF NOT EXISTS idx_inv_created ON investigations(created_at DESC)
        """)
        await db.execute("""
            CREATE INDEX IF NOT EXISTS idx_inv_observable ON investigations(observable)
        """)

        await db.execute("""
            CREATE TABLE IF NOT EXISTS api_tokens (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                token_prefix TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                scopes_json TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                request_count INTEGER NOT NULL DEFAULT 0,
                last_used_at TEXT NULL,
                expires_at TEXT NULL,
                created_at TEXT NOT NULL
            )
        """)

        await db.execute("""
            CREATE TABLE IF NOT EXISTS webhooks (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                url TEXT NOT NULL,
                secret TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                min_risk_score REAL NOT NULL DEFAULT 0.0,
                events_json TEXT NOT NULL,
                last_status TEXT NULL,
                last_triggered_at TEXT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        await db.commit()


async def get_system_settings() -> Dict[str, Any]:
    settings = dict(DEFAULT_SYSTEM_SETTINGS)
    async with aiosqlite.connect(SQLITE_PATH) as db:
        async with db.execute("SELECT key, value_json FROM system_settings") as cursor:
            async for row in cursor:
                try:
                    settings[row[0]] = json.loads(row[1])
                except Exception:
                    pass
    return settings


async def update_system_settings(updates: Dict[str, Any]) -> Dict[str, Any]:
    now = utc_now_iso()
    async with aiosqlite.connect(SQLITE_PATH) as db:
        for k, v in updates.items():
            await db.execute(
                """
                INSERT INTO system_settings (key, value_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at
                """,
                (k, json.dumps(v), now),
            )
        await db.commit()
    return await get_system_settings()


async def get_all_provider_configs_raw() -> Dict[str, Dict[str, Any]]:
    configs: Dict[str, Dict[str, Any]] = {}
    async with aiosqlite.connect(SQLITE_PATH) as db:
        async with db.execute(
            "SELECT provider_id, enabled, mode, config_json, updated_at FROM provider_configs"
        ) as cursor:
            async for row in cursor:
                try:
                    cfg = json.loads(row[3]) if row[3] else {}
                except Exception:
                    cfg = {}
                configs[row[0]] = {
                    "enabled": bool(row[1]),
                    "mode": row[2] or "auto",
                    "config": cfg,
                    "updated_at": row[4],
                }
    return configs


async def get_provider_config_raw(provider_id: str) -> Optional[Dict[str, Any]]:
    async with aiosqlite.connect(SQLITE_PATH) as db:
        async with db.execute(
            "SELECT provider_id, enabled, mode, config_json, updated_at FROM provider_configs WHERE provider_id = ?",
            (provider_id,),
        ) as cursor:
            row = await cursor.fetchone()
            if not row:
                return None
            try:
                cfg = json.loads(row[3]) if row[3] else {}
            except Exception:
                cfg = {}
            return {
                "enabled": bool(row[1]),
                "mode": row[2] or "auto",
                "config": cfg,
                "updated_at": row[4],
            }


async def save_provider_config(
    provider_id: str,
    enabled: bool,
    mode: str,
    incoming_config: Dict[str, Any],
    secret_fields: List[str],
) -> Dict[str, Any]:
    """
    Saves provider config while preserving existing secret values when the client
    submits a masked placeholder or leaves a previously saved secret blank.
    Sending '__CLEAR__' explicitly clears a secret field.
    """
    existing = await get_provider_config_raw(provider_id)
    merged_config = dict(existing["config"]) if existing else {}

    for k, v in (incoming_config or {}).items():
        if k in secret_fields:
            if v == "__CLEAR__":
                merged_config[k] = ""
            elif v is None or str(v).strip() == "" or str(v).startswith(SECRET_MASK):
                # Keep existing secret if already set
                if k not in merged_config:
                    merged_config[k] = ""
            else:
                merged_config[k] = str(v).strip()
        else:
            merged_config[k] = v

    now = utc_now_iso()
    async with aiosqlite.connect(SQLITE_PATH) as db:
        await db.execute(
            """
            INSERT INTO provider_configs (provider_id, enabled, mode, config_json, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(provider_id) DO UPDATE SET
                enabled=excluded.enabled,
                mode=excluded.mode,
                config_json=excluded.config_json,
                updated_at=excluded.updated_at
            """,
            (provider_id, 1 if enabled else 0, mode, json.dumps(merged_config), now),
        )
        await db.commit()

    return {
        "enabled": enabled,
        "mode": mode,
        "config": merged_config,
        "updated_at": now,
    }


def mask_config(config: Dict[str, Any], secret_fields: List[str]) -> Dict[str, Any]:
    """Returns a UI-safe copy of provider config with secret values masked."""
    masked = {}
    for k, v in (config or {}).items():
        if k in secret_fields:
            s = str(v or "")
            if len(s) > 4:
                masked[k] = f"{SECRET_MASK}{s[-4:]}"
            elif len(s) > 0:
                masked[k] = SECRET_MASK
            else:
                masked[k] = ""
        else:
            masked[k] = v
    return masked


async def save_investigation(record: Dict[str, Any]) -> None:
    now = utc_now_iso()
    created_at = record.get("created_at") or now
    record["created_at"] = created_at
    record["updated_at"] = now

    async with aiosqlite.connect(SQLITE_PATH) as db:
        await db.execute(
            """
            INSERT INTO investigations (
                id, observable, observable_type, defanged, status,
                risk_score, risk_level, verdict, chain_depth,
                node_count, provider_count, duration_ms,
                payload_json, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                status=excluded.status,
                risk_score=excluded.risk_score,
                risk_level=excluded.risk_level,
                verdict=excluded.verdict,
                node_count=excluded.node_count,
                provider_count=excluded.provider_count,
                duration_ms=excluded.duration_ms,
                payload_json=excluded.payload_json,
                updated_at=excluded.updated_at
            """,
            (
                record["id"],
                record["observable"],
                record["observable_type"],
                record.get("defanged", record["observable"]),
                record.get("status", "completed"),
                float(record.get("risk_score", 0.0)),
                record.get("risk_level", "CLEAN"),
                record.get("verdict", "CLEAN"),
                int(record.get("chain_depth", 1)),
                int(len(record.get("nodes", []))),
                int(record.get("stats", {}).get("providers_executed", 0)),
                int(record.get("duration_ms", 0)),
                json.dumps(record),
                created_at,
                now,
            ),
        )
        await db.commit()


async def list_investigations(limit: int = 50, search: str = "", obs_type: str = "") -> List[Dict[str, Any]]:
    query = """
        SELECT id, observable, observable_type, defanged, status,
               risk_score, risk_level, verdict, chain_depth,
               node_count, provider_count, duration_ms, created_at, updated_at
        FROM investigations
        WHERE 1=1
    """
    params: List[Any] = []
    if search:
        query += " AND observable LIKE ?"
        params.append(f"%{search.strip()}%")
    if obs_type:
        query += " AND observable_type = ?"
        params.append(obs_type.strip())
    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)

    items = []
    async with aiosqlite.connect(SQLITE_PATH) as db:
        async with db.execute(query, params) as cursor:
            async for row in cursor:
                items.append({
                    "id": row[0],
                    "observable": row[1],
                    "observable_type": row[2],
                    "defanged": row[3],
                    "status": row[4],
                    "risk_score": row[5],
                    "risk_level": row[6],
                    "verdict": row[7],
                    "chain_depth": row[8],
                    "node_count": row[9],
                    "provider_count": row[10],
                    "duration_ms": row[11],
                    "created_at": row[12],
                    "updated_at": row[13],
                })
    return items


async def get_investigation(inv_id: str) -> Optional[Dict[str, Any]]:
    async with aiosqlite.connect(SQLITE_PATH) as db:
        async with db.execute(
            "SELECT payload_json FROM investigations WHERE id = ?", (inv_id,)
        ) as cursor:
            row = await cursor.fetchone()
            if not row:
                return None
            return json.loads(row[0])


async def delete_investigation(inv_id: str) -> bool:
    async with aiosqlite.connect(SQLITE_PATH) as db:
        cursor = await db.execute("DELETE FROM investigations WHERE id = ?", (inv_id,))
        await db.commit()
        return cursor.rowcount > 0


async def get_db_stats() -> Dict[str, Any]:
    async with aiosqlite.connect(SQLITE_PATH) as db:
        async with db.execute("SELECT COUNT(*), AVG(risk_score) FROM investigations") as cur:
            row = await cur.fetchone()
            total = row[0] if row else 0
            avg_risk = round(float(row[1] or 0.0), 1) if row else 0.0

        async with db.execute(
            "SELECT risk_level, COUNT(*) FROM investigations GROUP BY risk_level"
        ) as cur:
            by_level = {r[0]: r[1] for r in await cur.fetchall()}

        async with db.execute(
            "SELECT observable_type, COUNT(*) FROM investigations GROUP BY observable_type"
        ) as cur:
            by_type = {r[0]: r[1] for r in await cur.fetchall()}

    size_bytes = os.path.getsize(SQLITE_PATH) if os.path.exists(SQLITE_PATH) else 0
    return {
        "total_investigations": total,
        "avg_risk_score": avg_risk,
        "by_risk_level": by_level,
        "by_observable_type": by_type,
        "db_size_bytes": size_bytes,
    }


# --- API Token Management (SHA-256 Hashed at Rest) ---

async def create_api_token(
    token_id: str,
    name: str,
    token_prefix: str,
    token_hash: str,
    scopes: List[str],
    expires_at: Optional[str] = None,
) -> Dict[str, Any]:
    now = utc_now_iso()
    async with aiosqlite.connect(SQLITE_PATH) as db:
        await db.execute(
            """
            INSERT INTO api_tokens (
                id, name, token_prefix, token_hash, scopes_json,
                enabled, request_count, last_used_at, expires_at, created_at
            ) VALUES (?, ?, ?, ?, ?, 1, 0, NULL, ?, ?)
            """,
            (token_id, name.strip(), token_prefix, token_hash, json.dumps(scopes), expires_at, now),
        )
        await db.commit()
    return {
        "id": token_id,
        "name": name.strip(),
        "token_prefix": token_prefix,
        "scopes": scopes,
        "enabled": True,
        "request_count": 0,
        "last_used_at": None,
        "expires_at": expires_at,
        "created_at": now,
    }


async def list_api_tokens() -> List[Dict[str, Any]]:
    items = []
    async with aiosqlite.connect(SQLITE_PATH) as db:
        async with db.execute(
            """
            SELECT id, name, token_prefix, scopes_json, enabled,
                   request_count, last_used_at, expires_at, created_at
            FROM api_tokens
            ORDER BY created_at DESC
            """
        ) as cur:
            async for row in cur:
                try:
                    scopes = json.loads(row[3]) if row[3] else []
                except Exception:
                    scopes = []
                items.append({
                    "id": row[0],
                    "name": row[1],
                    "token_prefix": row[2],
                    "scopes": scopes,
                    "enabled": bool(row[4]),
                    "request_count": row[5],
                    "last_used_at": row[6],
                    "expires_at": row[7],
                    "created_at": row[8],
                })
    return items


async def find_api_token_by_hash(token_hash: str) -> Optional[Dict[str, Any]]:
    async with aiosqlite.connect(SQLITE_PATH) as db:
        async with db.execute(
            """
            SELECT id, name, token_prefix, token_hash, scopes_json, enabled,
                   request_count, last_used_at, expires_at, created_at
            FROM api_tokens WHERE token_hash = ?
            """,
            (token_hash,),
        ) as cur:
            row = await cur.fetchone()
            if not row:
                return None
            return {
                "id": row[0],
                "name": row[1],
                "token_prefix": row[2],
                "token_hash": row[3],
                "scopes": json.loads(row[4]) if row[4] else [],
                "enabled": bool(row[5]),
                "request_count": row[6],
                "last_used_at": row[7],
                "expires_at": row[8],
                "created_at": row[9],
            }


async def record_token_usage(token_id: str) -> None:
    now = utc_now_iso()
    async with aiosqlite.connect(SQLITE_PATH) as db:
        await db.execute(
            "UPDATE api_tokens SET request_count = request_count + 1, last_used_at = ? WHERE id = ?",
            (now, token_id),
        )
        await db.commit()


async def toggle_api_token(token_id: str, enabled: bool) -> bool:
    async with aiosqlite.connect(SQLITE_PATH) as db:
        cur = await db.execute(
            "UPDATE api_tokens SET enabled = ? WHERE id = ?",
            (1 if enabled else 0, token_id),
        )
        await db.commit()
        return cur.rowcount > 0


async def delete_api_token(token_id: str) -> bool:
    async with aiosqlite.connect(SQLITE_PATH) as db:
        cur = await db.execute("DELETE FROM api_tokens WHERE id = ?", (token_id,))
        await db.commit()
        return cur.rowcount > 0


# --- Outbound Webhooks ---

async def create_webhook(
    webhook_id: str,
    name: str,
    url: str,
    secret: str,
    min_risk_score: float,
    events: List[str],
    enabled: bool = True,
) -> Dict[str, Any]:
    now = utc_now_iso()
    async with aiosqlite.connect(SQLITE_PATH) as db:
        await db.execute(
            """
            INSERT INTO webhooks (
                id, name, url, secret, enabled, min_risk_score,
                events_json, last_status, last_triggered_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)
            """,
            (
                webhook_id, name.strip(), url.strip(), secret.strip(),
                1 if enabled else 0, float(min_risk_score), json.dumps(events), now, now,
            ),
        )
        await db.commit()
    return await get_webhook(webhook_id, mask_secret=True)


async def list_webhooks(mask_secret: bool = True) -> List[Dict[str, Any]]:
    items = []
    async with aiosqlite.connect(SQLITE_PATH) as db:
        async with db.execute(
            """
            SELECT id, name, url, secret, enabled, min_risk_score,
                   events_json, last_status, last_triggered_at, created_at, updated_at
            FROM webhooks ORDER BY created_at DESC
            """
        ) as cur:
            async for row in cur:
                secret_val = row[3] or ""
                masked = (f"{SECRET_MASK}{secret_val[-4:]}" if len(secret_val) > 4 else (SECRET_MASK if secret_val else "")) if mask_secret else secret_val
                items.append({
                    "id": row[0],
                    "name": row[1],
                    "url": row[2],
                    "secret": masked,
                    "has_secret": bool(secret_val),
                    "enabled": bool(row[4]),
                    "min_risk_score": float(row[5] or 0.0),
                    "events": json.loads(row[6]) if row[6] else [],
                    "last_status": row[7],
                    "last_triggered_at": row[8],
                    "created_at": row[9],
                    "updated_at": row[10],
                })
    return items


async def get_webhook(webhook_id: str, mask_secret: bool = True) -> Optional[Dict[str, Any]]:
    items = await list_webhooks(mask_secret=mask_secret)
    for item in items:
        if item["id"] == webhook_id:
            return item
    return None


async def update_webhook(
    webhook_id: str,
    enabled: Optional[bool] = None,
    min_risk_score: Optional[float] = None,
    last_status: Optional[str] = None,
    last_triggered_at: Optional[str] = None,
) -> bool:
    fields = []
    params: List[Any] = []
    if enabled is not None:
        fields.append("enabled = ?")
        params.append(1 if enabled else 0)
    if min_risk_score is not None:
        fields.append("min_risk_score = ?")
        params.append(float(min_risk_score))
    if last_status is not None:
        fields.append("last_status = ?")
        params.append(last_status)
    if last_triggered_at is not None:
        fields.append("last_triggered_at = ?")
        params.append(last_triggered_at)
    if not fields:
        return False
    fields.append("updated_at = ?")
    params.append(utc_now_iso())
    params.append(webhook_id)
    async with aiosqlite.connect(SQLITE_PATH) as db:
        cur = await db.execute(f"UPDATE webhooks SET {', '.join(fields)} WHERE id = ?", params)
        await db.commit()
        return cur.rowcount > 0


async def delete_webhook(webhook_id: str) -> bool:
    async with aiosqlite.connect(SQLITE_PATH) as db:
        cur = await db.execute("DELETE FROM webhooks WHERE id = ?", (webhook_id,))
        await db.commit()
        return cur.rowcount > 0

