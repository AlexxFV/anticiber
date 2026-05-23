from __future__ import annotations

import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request

from app.core.config import get_settings

settings = get_settings()

_bucket: defaultdict[str, deque[float]] = defaultdict(deque)


async def rate_limit_guard(request: Request) -> None:
    client_ip = request.client.host if request.client else "unknown"
    key = f"{client_ip}:{request.url.path}"
    now = time.time()
    window = 60
    limit = settings.rate_limit_per_minute
    events = _bucket[key]
    while events and (now - events[0]) > window:
        events.popleft()
    if len(events) >= limit:
        raise HTTPException(status_code=429, detail="Límite de peticiones superado. Intenta de nuevo en un minuto.")
    events.append(now)

