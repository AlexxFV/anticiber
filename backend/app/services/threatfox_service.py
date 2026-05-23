from __future__ import annotations

from typing import Any

import httpx

from app.core.config import get_settings
from app.services.cache_service import get_cache, set_cache

settings = get_settings()


def is_configured() -> bool:
    return bool(settings.threatfox_api_key)


async def test_connection() -> dict[str, Any]:
    if not is_configured():
        return {"status": "sin_configurar", "ok": False}
    payload = {"query": "get_iocs", "days": 1}
    try:
        async with httpx.AsyncClient(timeout=settings.request_timeout_seconds) as client:
            resp = await client.post(
                "https://threatfox-api.abuse.ch/api/v1/",
                json=payload,
                headers={"Auth-Key": settings.threatfox_api_key, "Content-Type": "application/json"},
            )
            ok = resp.is_success and resp.json().get("query_status") in {"ok", "no_result"}
            return {"status": "ok" if ok else "error", "ok": ok}
    except Exception:
        return {"status": "error", "ok": False}


async def search_ioc(query: str) -> dict[str, Any]:
    cache_key = f"threatfox:{query}"
    cached = get_cache(cache_key)
    if cached:
        return cached

    if not is_configured():
        demo = _demo_threatfox_response(query)
        set_cache(cache_key, demo, ttl_seconds=180)
        return demo

    payload = {"query": "search_ioc", "search_term": query}
    try:
        async with httpx.AsyncClient(timeout=settings.request_timeout_seconds) as client:
            resp = await client.post(
                "https://threatfox-api.abuse.ch/api/v1/",
                json=payload,
                headers={"Auth-Key": settings.threatfox_api_key, "Content-Type": "application/json"},
            )
            resp.raise_for_status()
            data = resp.json()
            if data.get("query_status") != "ok":
                result = {"source": "ThreatFox", "matches": [], "raw": data}
                set_cache(cache_key, result, ttl_seconds=120)
                return result
            records = data.get("data", [])
            matches = [
                {
                    "ioc": record.get("ioc"),
                    "type": record.get("ioc_type"),
                    "threat_type": record.get("threat_type"),
                    "malware": record.get("malware"),
                    "confidence": record.get("confidence_level"),
                    "first_seen": record.get("first_seen"),
                }
                for record in records[:50]
            ]
            result = {"source": "ThreatFox", "matches": matches, "raw": records}
            set_cache(cache_key, result, ttl_seconds=300)
            return result
    except Exception as exc:
        fallback = _demo_threatfox_response(query)
        fallback["raw"] = {"error": str(exc), "fallback_demo": True}
        set_cache(cache_key, fallback, ttl_seconds=120)
        return fallback


def _demo_threatfox_response(query: str) -> dict[str, Any]:
    normalized = query.lower()
    matches = []
    if any(token in normalized for token in ["phish", "login", "auth", "secure"]):
        matches.append(
            {
                "ioc": query,
                "type": "url",
                "threat_type": "phishing",
                "malware": None,
                "confidence": 55,
                "first_seen": None,
            }
        )
    if any(token in normalized for token in ["payload", ".exe", ".zip", "update", "download"]):
        matches.append(
            {
                "ioc": query,
                "type": "url",
                "threat_type": "payload_delivery",
                "malware": "win.redline",
                "confidence": 65,
                "first_seen": None,
            }
        )
    if any(token in normalized for token in ["c2", "command", "bot", "xworm", "qakbot"]):
        matches.append(
            {
                "ioc": query,
                "type": "domain",
                "threat_type": "botnet_cc",
                "malware": "win.xworm",
                "confidence": 72,
                "first_seen": None,
            }
        )
    return {"source": "ThreatFox-demo", "matches": matches, "raw": {"demo": True, "query": query}}
