from __future__ import annotations

import csv
import io
import json
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import get_db_session, limited
from app.models import ThreatIndicator
from app.schemas.contracts import ThreatIndicatorOut

router = APIRouter(prefix="/history", tags=["Histórico"])


@router.get("", response_model=list[ThreatIndicatorOut], dependencies=[Depends(limited)])
def list_history(
    db: Session = Depends(get_db_session),
    ioc_type: str | None = None,
    severity: str | None = None,
    source: str | None = None,
    q: str | None = None,
    limit: int = Query(default=500, ge=1, le=2000),
) -> list[ThreatIndicator]:
    stmt = select(ThreatIndicator).order_by(desc(ThreatIndicator.updated_at))
    if ioc_type:
        stmt = stmt.where(ThreatIndicator.type == ioc_type)
    if severity:
        stmt = stmt.where(ThreatIndicator.severity == severity)
    if source:
        stmt = stmt.where(ThreatIndicator.source == source)
    if q:
        stmt = stmt.where(ThreatIndicator.value.contains(q))
    return list(db.scalars(stmt.limit(limit)))


@router.get("/export/csv", dependencies=[Depends(limited)])
def export_csv(db: Session = Depends(get_db_session)) -> Response:
    rows = list(db.scalars(select(ThreatIndicator).order_by(desc(ThreatIndicator.updated_at)).limit(2000)))
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id", "type", "value", "source", "risk_score", "severity", "first_seen", "last_seen", "tags"])
    for row in rows:
        writer.writerow([row.id, row.type, row.value, row.source, row.risk_score, row.severity, row.first_seen, row.last_seen, row.tags])
    csv_data = output.getvalue()
    filename = f"anticiber_history_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"
    return Response(
        content=csv_data,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/export/json", dependencies=[Depends(limited)])
def export_json(db: Session = Depends(get_db_session)) -> Response:
    rows = list(db.scalars(select(ThreatIndicator).order_by(desc(ThreatIndicator.updated_at)).limit(2000)))
    payload = [
        {
            "id": row.id,
            "type": row.type,
            "value": row.value,
            "source": row.source,
            "risk_score": row.risk_score,
            "severity": row.severity,
            "first_seen": row.first_seen.isoformat() if row.first_seen else None,
            "last_seen": row.last_seen.isoformat() if row.last_seen else None,
            "tags": row.tags,
            "raw_data_json": row.raw_data_json,
        }
        for row in rows
    ]
    filename = f"anticiber_history_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json"
    return Response(
        content=json.dumps(payload, ensure_ascii=False, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )

