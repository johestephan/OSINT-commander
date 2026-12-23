"""
OSINT Commander — Modular Provider Registry
Auto-discovers sovereign & 3rd-party enrichment plugins and merges them with catalog metadata.

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

import importlib
import inspect
import json
import os
import sys
from typing import Any, Dict, List, Optional

from base_provider import BaseEnrichmentProvider

CATALOG_PATH = os.getenv(
    "CATALOG_PATH",
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../config/providers_catalog.json")),
)


class ProviderRegistry:
    def __init__(self) -> None:
        self.providers: Dict[str, BaseEnrichmentProvider] = {}
        self.catalog: Dict[str, Dict[str, Any]] = {}
        self.catalog_order: List[str] = []
        self._load_catalog()
        self.discover_providers()

    def _load_catalog(self) -> None:
        self.catalog.clear()
        self.catalog_order.clear()
        if not os.path.exists(CATALOG_PATH):
            print(f"[ProviderRegistry] Catalog not found at {CATALOG_PATH}")
            return
        try:
            with open(CATALOG_PATH, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
            for item in raw.get("providers", []):
                pid = item["id"]
                self.catalog[pid] = item
                self.catalog_order.append(pid)
        except Exception as exc:
            print(f"[ProviderRegistry] Failed to load catalog: {exc}")

    def discover_providers(self) -> None:
        self.providers.clear()
        providers_dir = os.path.join(os.path.dirname(__file__), "providers")
        if not os.path.exists(providers_dir):
            return
        if providers_dir not in sys.path:
            sys.path.insert(0, providers_dir)

        for filename in sorted(os.listdir(providers_dir)):
            if not filename.endswith(".py") or filename.startswith("__"):
                continue
            mod_name = filename[:-3]
            try:
                module = importlib.import_module(mod_name)
                for attr_name in dir(module):
                    attr = getattr(module, attr_name)
                    if (
                        inspect.isclass(attr)
                        and issubclass(attr, BaseEnrichmentProvider)
                        and attr is not BaseEnrichmentProvider
                    ):
                        instance = attr()
                        self.providers[instance.id] = instance
                        print(f"[ProviderRegistry] Loaded provider: {instance.id} ({instance.name})")
            except Exception as exc:
                print(f"[ProviderRegistry] Error loading {filename}: {exc}", file=sys.stderr)

    def get(self, provider_id: str) -> Optional[BaseEnrichmentProvider]:
        return self.providers.get(provider_id)

    def get_catalog_entry(self, provider_id: str) -> Dict[str, Any]:
        return self.catalog.get(provider_id, {})

    def get_secret_fields(self, provider_id: str) -> List[str]:
        entry = self.catalog.get(provider_id, {})
        fields = [
            f["name"] for f in entry.get("config_fields", []) if f.get("type") == "password"
        ]
        if not fields and entry.get("requires_api_key"):
            fields.append("api_key")
        return fields

    def list_catalog_ordered(self) -> List[Dict[str, Any]]:
        ordered = []
        seen = set()
        for pid in self.catalog_order:
            if pid in self.providers:
                ordered.append(self._merge_meta(pid))
                seen.add(pid)
        for pid in sorted(self.providers.keys()):
            if pid not in seen:
                ordered.append(self._merge_meta(pid))
        return ordered

    def _merge_meta(self, provider_id: str) -> Dict[str, Any]:
        inst = self.providers[provider_id]
        cat = self.catalog.get(provider_id, {})
        return {
            "id": inst.id,
            "name": cat.get("name", inst.name),
            "category": cat.get("category", inst.category),
            "icon": cat.get("icon", "🔎"),
            "badge": cat.get("badge", "Core"),
            "description": cat.get("description", ""),
            "docs_url": cat.get("docs_url", ""),
            "requires_api_key": cat.get("requires_api_key", inst.requires_api_key),
            "is_active_probe": inst.is_active_probe,
            "default_enabled": cat.get("default_enabled", not inst.requires_api_key),
            "default_mode": cat.get("default_mode", "auto"),
            "supported_types": cat.get("supported_types", inst.supported_types),
            "chains_to": cat.get("chains_to", []),
            "config_fields": cat.get("config_fields", []),
        }


registry = ProviderRegistry()
