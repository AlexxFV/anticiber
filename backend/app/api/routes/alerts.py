from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import get_db_session, limited
from app.models import Alert
from app.schemas.contracts import AlertOut
from app.services.alert_service import resolve_alert

router = APIRouter(prefix="/alerts", tags=["Alertas"])


@router.get("", response_model=list[AlertOut], dependencies=[Depends(limited)])
def list_alerts(db: Session = Depends(get_db_session), status: str | None = None) -> list[Alert]:
    stmt = select(Alert).order_by(desc(Alert.created_at))
    if status:
        stmt = stmt.where(Alert.status == status)
    return list(db.scalars(stmt.limit(300)))


@router.patch("/{alert_id}/resolve", response_model=AlertOut, dependencies=[Depends(limited)])
def resolve(alert_id: int, db: Session = Depends(get_db_session)) -> Alert:
    row = db.get(Alert, alert_id)
    if not row:
        raise HTTPException(status_code=404, detail="Alerta no encontrada")
    return resolve_alert(db, row)

