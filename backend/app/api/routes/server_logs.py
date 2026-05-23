from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import get_db_session, limited
from app.core.config import get_settings
from app.models import ServerAttack
from app.schemas.contracts import APIMessage, ServerAttackOut
from app.services.alert_service import create_alert
from app.services.nginx_log_analyzer import analyze_log_lines

router = APIRouter(prefix="/server-logs", tags=["Ataques en servidor"])
settings = get_settings()


class AnalyzePathIn(BaseModel):
    path: str | None = None
    max_lines: int = 5000


def _persist_events(db: Session, events: list[dict]) -> int:
    added = 0
    for event in events:
        row = ServerAttack(
            timestamp=event.get("timestamp", datetime.utcnow()),
            source_ip=event.get("source_ip", "unknown"),
            method=event.get("method", "GET"),
            path=event.get("path", "/"),
            status_code=event.get("status_code"),
            user_agent=event.get("user_agent"),
            attack_type=event.get("attack_type", "unknown"),
            detection_reason=event.get("detection_reason", "Regla defensiva"),
            severity=event.get("severity", "media"),
            recommendation=event.get("recommendation", "Revisar en SOC."),
            raw_log_line=event.get("raw_log_line", ""),
        )
        db.add(row)
        added += 1
    db.commit()
    return added


@router.post("/upload", response_model=APIMessage, dependencies=[Depends(limited)])
async def upload_log(file: UploadFile = File(...), db: Session = Depends(get_db_session)) -> APIMessage:
    if not file.filename.lower().endswith(".log"):
        raise HTTPException(status_code=400, detail="Solo se admiten archivos .log")
    raw = await file.read()
    max_bytes = settings.max_upload_size_mb * 1024 * 1024
    if len(raw) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Archivo demasiado grande. Máximo permitido: {settings.max_upload_size_mb} MB.",
        )
    content = raw.decode("utf-8", errors="ignore")
    lines = content.splitlines()
    events = analyze_log_lines(lines)
    added = _persist_events(db, events)
    if any(event["severity"] in {"alta", "critica"} for event in events):
        create_alert(
            db,
            title="Ataques detectados en archivo Nginx",
            description=f"Se detectaron {len(events)} eventos sospechosos ({added} almacenados).",
            severity="alta",
            module="server-logs",
            related_ioc=events[0]["source_ip"] if events else None,
        )
    return APIMessage(message=f"Archivo analizado. Eventos detectados: {len(events)}.")


@router.post("/analyze", response_model=APIMessage, dependencies=[Depends(limited)])
def analyze_from_path(payload: AnalyzePathIn, db: Session = Depends(get_db_session)) -> APIMessage:
    candidate = payload.path or settings.nginx_log_path
    if not candidate:
        raise HTTPException(status_code=400, detail="No hay ruta de log configurada.")
    path = Path(candidate).expanduser().resolve()
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"Ruta no encontrada: {path}")

    with path.open("r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()[-payload.max_lines :]
    events = analyze_log_lines(lines)
    added = _persist_events(db, events)
    return APIMessage(message=f"Análisis completado desde ruta local. Eventos: {len(events)} (guardados: {added}).")


@router.get("/events", response_model=list[ServerAttackOut], dependencies=[Depends(limited)])
def list_events(
    db: Session = Depends(get_db_session),
    severity: str | None = None,
    attack_type: str | None = None,
    source_ip: str | None = None,
) -> list[ServerAttack]:
    stmt = select(ServerAttack).order_by(desc(ServerAttack.timestamp))
    if severity:
        stmt = stmt.where(ServerAttack.severity == severity)
    if attack_type:
        stmt = stmt.where(ServerAttack.attack_type == attack_type)
    if source_ip:
        stmt = stmt.where(ServerAttack.source_ip == source_ip)
    return list(db.scalars(stmt.limit(500)))


@router.get("/stats", dependencies=[Depends(limited)])
def get_stats(db: Session = Depends(get_db_session)) -> dict:
    since = datetime.utcnow() - timedelta(days=7)
    rows = list(db.scalars(select(ServerAttack).where(ServerAttack.timestamp >= since)))
    by_severity = Counter(row.severity for row in rows)
    by_type = Counter(row.attack_type for row in rows)
    by_ip = Counter(row.source_ip for row in rows).most_common(10)
    return {
        "total_events_7d": len(rows),
        "by_severity": dict(by_severity),
        "by_attack_type": dict(by_type),
        "top_source_ips": [{"ip": ip, "count": count} for ip, count in by_ip],
    }
