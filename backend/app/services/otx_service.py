from __future__ import annotations

from typing import Any

import httpx

from app.core.config import get_settings
from app.services.cache_service import get_cache, set_cache

settings = get_settings()


def _headers() -> dict[str, str]:
    return {"X-OTX-API-KEY": settings.otx_api_key} if settings.otx_api_key else {}


def is_configured() -> bool:
    return bool(settings.otx_api_key)


async def test_connection() -> dict[str, Any]:
    if not is_configured():
        return {"status": "sin_configurar", "ok": False}
    try:
        async with httpx.AsyncClient(timeout=settings.request_timeout_seconds) as client:
            resp = await client.get("https://otx.alienvault.com/api/v1/pulses/subscribed", headers=_headers())
            return {"status": "ok" if resp.is_success else "error", "ok": resp.is_success}
    except Exception:
        return {"status": "error", "ok": False}


async def lookup_indicator(indicator_type: str, value: str) -> dict[str, Any]:
    cache_key = f"otx:{indicator_type}:{value}"
    cached = get_cache(cache_key)
    if cached:
        return cached

    if not is_configured():
        data = {"source": "OTX-demo", "pulses_count": 0, "tags": ["demo"], "raw": {"demo": True}}
        set_cache(cache_key, data, ttl_seconds=180)
        return data
    try:
        url = f"https://otx.alienvault.com/api/v1/indicators/{indicator_type}/{value}/general"
        async with httpx.AsyncClient(timeout=settings.request_timeout_seconds) as client:
            resp = await client.get(url, headers=_headers())
            resp.raise_for_status()
            data = resp.json()
            pulses = data.get("pulse_info", {}).get("count", 0)
            result = {
                "source": "OTX",
                "pulses_count": pulses,
                "tags": data.get("sections", []),
                "raw": data,
            }
            set_cache(cache_key, result, ttl_seconds=300)
            return result
    except Exception as exc:
        result = {"source": "OTX", "error": str(exc), "pulses_count": 0, "tags": [], "raw": {}}
        set_cache(cache_key, result, ttl_seconds=60)
        return result
