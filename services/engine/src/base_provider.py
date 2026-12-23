"""
OSINT Commander — Base Enrichment Provider Interface
Inspired by HopTrace's modular plug-and-play threat intelligence architecture.

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

from typing import Any, Dict, List


class BaseEnrichmentProvider:
    id: str = "base"
    name: str = "Base OSINT Provider"
    category: str = "sovereign"  # "sovereign" | "third_party"
    supported_types: List[str] = []
    requires_api_key: bool = False
    is_active_probe: bool = False
    default_ttl: int = 1800

    async def enrich(
        self,
        observable: str,
        obs_type: str,
        config: Dict[str, Any],
        ctx: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Execute OSINT enrichment for the given observable.

        Returns a standardized dict:
        {
            "status": "ok" | "skipped" | "error" | "not_found",
            "summary": "Concise human-readable takeaway",
            "data": { ... structured key/value results ... },
            "discovered": [
                {"value": "...", "type": "domain|ip|email|url", "relation": "PTR", "reason": "..."}
            ],
            "risk_signals": [
                {"key": "...", "label": "...", "score": 25.0, "severity": "high", "detail": "..."}
            ]
        }
        """
        raise NotImplementedError("enrich() must be implemented by subclasses")

    async def test_connection(self, config: Dict[str, Any]) -> Dict[str, Any]:
        """Verifies connectivity / API key validity for the configuration page."""
        return {
            "ok": True,
            "message": f"{self.name} is a keyless sovereign provider and is ready.",
        }

    @staticmethod
    def ok(
        summary: str,
        data: Dict[str, Any],
        discovered: List[Dict[str, Any]] = None,
        risk_signals: List[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        return {
            "status": "ok",
            "summary": summary,
            "data": data,
            "discovered": discovered or [],
            "risk_signals": risk_signals or [],
        }

    @staticmethod
    def skipped(reason: str, data: Dict[str, Any] = None) -> Dict[str, Any]:
        return {
            "status": "skipped",
            "summary": reason,
            "data": data or {},
            "discovered": [],
            "risk_signals": [],
        }

    @staticmethod
    def not_found(summary: str, data: Dict[str, Any] = None) -> Dict[str, Any]:
        return {
            "status": "not_found",
            "summary": summary,
            "data": data or {},
            "discovered": [],
            "risk_signals": [],
        }

    @staticmethod
    def error(message: str) -> Dict[str, Any]:
        return {
            "status": "error",
            "summary": message,
            "data": {"error": message},
            "discovered": [],
            "risk_signals": [],
        }
