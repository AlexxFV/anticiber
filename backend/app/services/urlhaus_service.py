from __future__ import annotations

from typing import Any

import httpx

from app.core.config import get_settings
from app.services.cache_service import get_cache, set_cache

settings = get_settings()


async def fetch_recent_urls(limit: int = 100) -> list[dict[str, Any]]:
    cache_key = f"urlhaus:recent:{limit}"
    cached = get_cache(cache_key)
    if cached:
        return cached

    try:
        async with httpx.AsyncClient(timeout=settings.request_timeout_seconds) as client:
            resp = await client.get("https://urlhaus.abuse.ch/downloads/json_recent/")
            resp.raise_for_status()
            data = resp.json()
            records: list[dict[str, Any]] = []
            if isinstance(data, list):
                records = [row for row in data if isinstance(row, dict)]
            elif isinstance(data, dict):
                # New URLhaus format: dict(id -> [record])
                for _, value in data.items():
                    if isinstance(value, list):
                        for item in value:
                            if isinstance(item, dict):
                                records.append(item)
                    elif isinstance(value, dict):
                        records.append(value)

            normalized: list[dict[str, Any]] = []
            for row in records[:limit]:
                normalized.append(
                    {
                        "url": row.get("url"),
                        "domain": row.get("host"),
                        "status": row.get("url_status", "desconocido"),
                        "threat_type": row.get("threat"),
                        "malware_family": row.get("tags", [None])[0] if row.get("tags") else None,
                        "tags": row.get("tags", []),
                        "source": "URLhaus",
                        "first_seen": row.get("date_added"),
                        "last_seen": row.get("last_online"),
                        "raw": row,
                    }
                )
            set_cache(cache_key, normalized, ttl_seconds=900)
            return normalized
    except Exception:
        return []
