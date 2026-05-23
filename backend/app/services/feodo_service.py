from __future__ import annotations

from datetime import datetime
from typing import Any

import httpx

from app.core.config import get_settings
from app.services.cache_service import get_cache, set_cache

settings = get_settings()


async def fetch_c2_servers(limit: int = 100) -> list[dict[str, Any]]:
    cache_key = f"feodo:c2:{limit}"
    cached = get_cache(cache_key)
    if cached:
        return cached

    url = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json"
    try:
        async with httpx.AsyncClient(timeout=settings.request_timeout_seconds) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            data = resp.json()
            normalized = []
            for row in data[:limit]:
                normalized.append(
                    {
                        "host": row.get("ip_address"),
                        "ip": row.get("ip_address"),
                        "domain": None,
                        "port": row.get("port"),
                        "protocol": "tcp",
                        "malware_family": row.get("malware"),
                        "botnet": row.get("malware"),
                        "status": "activo",
                        "source": "Feodo Tracker",
                        "first_seen": row.get("first_seen") or datetime.utcnow().isoformat(),
                        "last_seen": row.get("last_online") or datetime.utcnow().isoformat(),
                        "country": row.get("country"),
                        "asn": row.get("as_number"),
                        "raw": row,
                    }
                )
            set_cache(cache_key, normalized, ttl_seconds=900)
            return normalized
    except Exception:
        return []
