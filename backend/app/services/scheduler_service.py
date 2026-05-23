from __future__ import annotations

import asyncio
import logging

from app.db.session import SessionLocal
from app.services.sync_service import sync_all_feeds

logger = logging.getLogger(__name__)
_task: asyncio.Task | None = None


async def _sync_once() -> None:
    with SessionLocal() as db:
        await sync_all_feeds(db)


async def _worker(interval_seconds: int) -> None:
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            await _sync_once()
        except Exception as exc:
            logger.warning("Scheduler sync error: %s", exc)


def start_scheduler(interval_seconds: int = 1800) -> None:
    global _task
    if _task and not _task.done():
        return
    loop = asyncio.get_running_loop()
    _task = loop.create_task(_worker(interval_seconds))


async def stop_scheduler() -> None:
    global _task
    if _task and not _task.done():
        _task.cancel()
        try:
            await _task
        except asyncio.CancelledError:
            pass
    _task = None
