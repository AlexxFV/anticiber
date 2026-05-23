from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.core.rate_limit import rate_limit_guard
from app.db.session import get_db


def get_db_session(db: Session = Depends(get_db)) -> Session:
    return db


async def limited(_: Request, __: None = Depends(rate_limit_guard)) -> None:
    return None

