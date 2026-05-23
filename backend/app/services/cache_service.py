from __future__ import annotations

import time
from typing import Any

_cache: dict[str, tuple[float, Any]] = {}


def get_cache(key: str) -> Any | None:
    item = _cache.get(key)
    if not item:
        return None
    expires_at, value = item
    if expires_at < time.time():
        _cache.pop(key, None)
        return None
    return value


def set_cache(key: str, value: Any, ttl_seconds: int = 300) -> None:
    _cache[key] = (time.time() + ttl_seconds, value)

