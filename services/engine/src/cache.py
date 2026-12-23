"""
OSINT Commander — Redis Enrichment Cache & Live Event Bus
Provides TTL-based API quota caching and real-time Pub/Sub pipeline events
with graceful degradation if Redis is temporarily unreachable.

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

import hashlib
import json
import os
from typing import Any, Dict, Optional
import redis.asyncio as aioredis

REDIS_URL = os.getenv("REDIS_URL", "redis://osint-redis:6379/0")
EVENT_CHANNEL = "osint:events"
CACHE_PREFIX = "osint:cache:"


class CacheAndBus:
    def __init__(self) -> None:
        self.client: Optional[aioredis.Redis] = None
        self.connected: bool = False

    async def connect(self) -> None:
        try:
            self.client = aioredis.from_url(
                REDIS_URL,
                encoding="utf-8",
                decode_responses=True,
                socket_connect_timeout=2.5,
                socket_timeout=2.5,
            )
            await self.client.ping()
            self.connected = True
        except Exception as exc:
            print(f"[CacheAndBus] Redis unavailable ({exc}); running in direct mode.")
            self.connected = False

    async def close(self) -> None:
        if self.client:
            try:
                await self.client.aclose()
            except Exception:
                pass
            self.client = None
            self.connected = False

    def _make_key(self, provider_id: str, obs_type: str, observable: str) -> str:
        digest = hashlib.sha256(f"{provider_id}:{obs_type}:{observable}".encode()).hexdigest()[:32]
        return f"{CACHE_PREFIX}{provider_id}:{digest}"

    async def get_cached(self, provider_id: str, obs_type: str, observable: str) -> Optional[Dict[str, Any]]:
        if not self.client:
            return None
        try:
            raw = await self.client.get(self._make_key(provider_id, obs_type, observable))
            if raw:
                return json.loads(raw)
        except Exception:
            self.connected = False
        return None

    async def set_cached(
        self, provider_id: str, obs_type: str, observable: str, payload: Dict[str, Any], ttl: int
    ) -> None:
        if not self.client or ttl <= 0:
            return
        try:
            await self.client.setex(
                self._make_key(provider_id, obs_type, observable),
                ttl,
                json.dumps(payload),
            )
            self.connected = True
        except Exception:
            self.connected = False

    async def publish_event(self, event_type: str, data: Dict[str, Any]) -> None:
        if not self.client:
            return
        try:
            message = json.dumps({"event": event_type, "data": data})
            await self.client.publish(EVENT_CHANNEL, message)
        except Exception:
            pass

    async def flush_cache(self) -> int:
        if not self.client:
            return 0
        deleted = 0
        try:
            keys = []
            async for key in self.client.scan_iter(match=f"{CACHE_PREFIX}*"):
                keys.append(key)
            if keys:
                deleted = await self.client.delete(*keys)
        except Exception:
            pass
        return deleted

    async def health(self) -> Dict[str, Any]:
        if not self.client:
            await self.connect()
        if not self.client:
            return {"online": False, "url": REDIS_URL, "cached_entries": 0}
        try:
            await self.client.ping()
            self.connected = True
            count = 0
            async for _ in self.client.scan_iter(match=f"{CACHE_PREFIX}*"):
                count += 1
            info = await self.client.info("memory")
            return {
                "online": True,
                "url": REDIS_URL,
                "cached_entries": count,
                "used_memory_human": info.get("used_memory_human", "0B"),
            }
        except Exception as exc:
            self.connected = False
            return {"online": False, "url": REDIS_URL, "error": str(exc), "cached_entries": 0}


bus = CacheAndBus()
