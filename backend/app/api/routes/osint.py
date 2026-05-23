from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import get_db_session, limited
from app.models import OSINTFinding, OSINTWatch
from app.schemas.contracts import APIMessage, OSINTFindingOut, OSINTWatchIn, OSINTWatchOut
from app.services import otx_service
from app.services.alert_service import create_alert

router = APIRouter(prefix="/osint", tags=["OSINT defensivo"])


@router.get("/watches", response_model=list[OSINTWatchOut], dependencies=[Depends(limited)])
def list_watches(db: Session = Depends(get_db_session)) -> list[OSINTWatch]:
    return list(db.scalars(select(OSINTWatch).order_by(desc(OSINTWatch.created_at)).limit(200)))


@router.post("/watches", response_model=OSINTWatchOut, dependencies=[Depends(limited)])
def create_watch(payload: OSINTWatchIn, db: Session = Depends(get_db_session)) -> OSINTWatch:
    row = OSINTWatch(
        target_type=payload.target_type,
        target_value=payload.target_value,
        organization=payload.organization,
        notes=payload.notes,
        enabled=payload.enabled,
        created_at=datetime.utcnow(),
        updated_at=datetime.utcnow(),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


@router.post("/analyze", response_model=APIMessage, dependencies=[Depends(limited)])
async def analyze_osint(db: Session = Depends(get_db_session), watch_id: int | None = None) -> APIMessage:
    watches = [db.get(OSINTWatch, watch_id)] if watch_id else list(db.scalars(select(OSINTWatch).where(OSINTWatch.enabled == True)))
    watches = [w for w in watches if w]
    if not watches:
        raise HTTPException(status_code=404, detail="No hay objetivos OSINT activos")

    total = 0
    for watch in watches:
        otx = await otx_service.lookup_indicator("domain", watch.target_value)
        pulses = otx.get("pulses_count", 0)
        severity = "alta" if pulses > 30 else "media" if pulses > 10 else "baja"
        finding = OSINTFinding(
            watch_id=watch.id,
            finding_type="otx_presence",
            title=f"Presencia de {watch.target_value} en OTX",
            description=f"Se detectaron {pulses} pulses asociados al objetivo monitorizado.",
            source="OTX",
            url=f"https://otx.alienvault.com/indicator/domain/{watch.target_value}",
            severity=severity,
            raw_data_json=otx.get("raw", {}),
            created_at=datetime.utcnow(),
        )
        db.add(finding)
        total += 1
        if severity in {"alta", "critica"}:
            create_alert(
                db,
                title="Hallazgo OSINT relevante",
                description=f"Objetivo {watch.target_value} con alta actividad en OTX.",
                severity=severity,
                module="osint",
                related_ioc=watch.target_value,
            )
    db.commit()
    return APIMessage(message=f"Análisis OSINT completado. Hallazgos generados: {total}.")


@router.get("/findings", response_model=list[OSINTFindingOut], dependencies=[Depends(limited)])
def list_findings(db: Session = Depends(get_db_session), watch_id: int | None = None) -> list[OSINTFinding]:
    stmt = select(OSINTFinding).order_by(desc(OSINTFinding.created_at))
    if watch_id:
        stmt = stmt.where(OSINTFinding.watch_id == watch_id)
    return list(db.scalars(stmt.limit(400)))

