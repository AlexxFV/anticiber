from __future__ import annotations

import base64
from typing import Any

import httpx

from app.core.config import get_settings
from app.services.cache_service import get_cache, set_cache

settings = get_settings()


def is_configured() -> bool:
    return bool(settings.virustotal_api_key)


def _headers() -> dict[str, str]:
    return {"x-apikey": settings.virustotal_api_key} if settings.virustotal_api_key else {}


async def test_connection() -> dict[str, Any]:
    if not is_configured():
        return {"status": "sin_configurar", "ok": False}
    try:
        async with httpx.AsyncClient(timeout=settings.request_timeout_seconds) as client:
            resp = await client.get("https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8", headers=_headers())
            return {"status": "ok" if resp.is_success else "error", "ok": resp.is_success}
    except Exception:
        return {"status": "error", "ok": False}


async def lookup(ioc_type: str, value: str) -> dict[str, Any]:
    cache_key = f"virustotal:{ioc_type}:{value}"
    cached = get_cache(cache_key)
    if cached:
        return cached

    if not is_configured():
        data = {"source": "VirusTotal-demo", "malicious": 0, "suspicious": 0, "raw": {"demo": True}}
        set_cache(cache_key, data, ttl_seconds=120)
        return data

    url_id = ""
    if ioc_type == "url":
        url_id = base64.urlsafe_b64encode(value.encode()).decode().strip("=")

    endpoint_by_type = {
        "ip": f"/ip_addresses/{value}",
        "domain": f"/domains/{value}",
        "url": f"/urls/{url_id}" if url_id else f"/urls/{value}",
        "sha256": f"/files/{value}",
        "sha1": f"/files/{value}",
        "md5": f"/files/{value}",
    }
    endpoint = endpoint_by_type.get(ioc_type)
    if not endpoint:
        data = {"source": "VirusTotal", "malicious": 0, "suspicious": 0, "raw": {}, "unsupported": True}
        set_cache(cache_key, data, ttl_seconds=120)
        return data
    try:
        async with httpx.AsyncClient(timeout=settings.request_timeout_seconds) as client:
            resp = await client.get(f"https://www.virustotal.com/api/v3{endpoint}", headers=_headers())
            resp.raise_for_status()
            data = resp.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            data = {
                "source": "VirusTotal",
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "raw": data,
            }
            set_cache(cache_key, data, ttl_seconds=240)
            return data
    except Exception as exc:
        data = {"source": "VirusTotal", "error": str(exc), "malicious": 0, "suspicious": 0, "raw": {}}
        set_cache(cache_key, data, ttl_seconds=60)
        return data
