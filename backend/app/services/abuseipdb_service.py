from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from app.core.config import get_settings
from app.services.cache_service import get_cache, set_cache

settings = get_settings()


def is_configured() -> bool:
    return bool(settings.abuseipdb_api_key)


async def test_connection() -> dict[str, Any]:
    if not is_configured():
        return {"status": "sin_configurar", "ok": False}
    try:
        async with httpx.AsyncClient(timeout=settings.request_timeout_seconds) as client:
            resp = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": "8.8.8.8", "maxAgeInDays": 90},
                headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"},
            )
            return {"status": "ok" if resp.is_success else "error", "ok": resp.is_success}
    except Exception:
        return {"status": "error", "ok": False}


async def lookup_ip(ip: str) -> dict[str, Any]:
    cache_key = f"abuseipdb:{ip}"
    cached = get_cache(cache_key)
    if cached:
        return cached

    if not is_configured():
        data = {
            "ip": ip,
            "country": None,
            "asn": None,
            "isp": None,
            "abuse_score": 0,
            "reports_count": 0,
            "categories": ["demo"],
            "source": "AbuseIPDB-demo",
            "last_reported_at": datetime.now(timezone.utc).isoformat(),
            "raw": {"demo": True},
        }
        set_cache(cache_key, data, ttl_seconds=180)
        return data

    try:
        async with httpx.AsyncClient(timeout=settings.request_timeout_seconds) as client:
            resp = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": True},
                headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"},
            )
            resp.raise_for_status()
            data = resp.json().get("data", {})
            categories = sorted(
                {
                    str(category)
                    for report in data.get("reports", [])[:20]
                    for category in report.get("categories", [])
                }
            )
            data = {
                "ip": ip,
                "country": data.get("countryCode"),
                "asn": data.get("asn"),
                "isp": data.get("isp"),
                "abuse_score": data.get("abuseConfidenceScore", 0),
                "reports_count": data.get("totalReports", 0),
                "categories": categories,
                "source": "AbuseIPDB",
                "last_reported_at": data.get("lastReportedAt"),
                "raw": data,
            }
            set_cache(cache_key, data, ttl_seconds=300)
            return data
    except Exception as exc:
        data = {
            "ip": ip,
            "source": "AbuseIPDB",
            "error": str(exc),
            "abuse_score": 0,
            "reports_count": 0,
            "categories": [],
            "raw": {},
        }
        set_cache(cache_key, data, ttl_seconds=60)
        return data
