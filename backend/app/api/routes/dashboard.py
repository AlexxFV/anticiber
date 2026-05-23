from __future__ import annotations

from datetime import datetime, timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_db_session, limited
from app.core.config import get_settings
from app.models import Alert, C2Server, IOCAnalysis, MalwareSample, MaliciousIP, MaliciousURL, PhishingCampaign, ServerAttack
from app.schemas.contracts import AlertOut, DashboardSummary, TimelinePoint
from app.services.config_service import list_integrations_status
from app.services.sync_service import sync_all_feeds

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])
settings = get_settings()


@router.get("/summary", response_model=DashboardSummary, dependencies=[Depends(limited)])
def get_summary(db: Session = Depends(get_db_session)) -> DashboardSummary:
    critical_alerts = db.scalar(select(func.count(Alert.id)).where(Alert.severity == "critica", Alert.status != "resuelta")) or 0
    high_alerts = db.scalar(select(func.count(Alert.id)).where(Alert.severity == "alta", Alert.status != "resuelta")) or 0
    if critical_alerts > 0:
        risk = "Crítico"
    elif high_alerts > 3:
        risk = "Alto"
    elif high_alerts > 0:
        risk = "Medio"
    else:
        risk = "Bajo"

    integrations = {item["service_name"]: item["status"] for item in list_integrations_status(db)}

    return DashboardSummary(
        malicious_ips=db.scalar(select(func.count(MaliciousIP.id))) or 0,
        malicious_urls=db.scalar(select(func.count(MaliciousURL.id))) or 0,
        phishing_campaigns=db.scalar(select(func.count(PhishingCampaign.id))) or 0,
        c2_active=db.scalar(select(func.count(C2Server.id)).where(C2Server.status == "activo")) or 0,
        server_attacks=db.scalar(select(func.count(ServerAttack.id))) or 0,
        ioc_analyzed=db.scalar(select(func.count(IOCAnalysis.id))) or 0,
        malware_samples=db.scalar(select(func.count(MalwareSample.id))) or 0,
        critical_alerts=critical_alerts,
        risk_level=risk,
        last_updated_at=datetime.utcnow(),
        integrations_status=integrations,
        demo_mode=settings.demo_mode,
    )


@router.get("/timeline", response_model=list[TimelinePoint], dependencies=[Depends(limited)])
def get_timeline(db: Session = Depends(get_db_session)) -> list[TimelinePoint]:
    today = datetime.utcnow().date()
    response: list[TimelinePoint] = []
    for i in range(6, -1, -1):
        date_key = today - timedelta(days=i)
        start = datetime.combine(date_key, datetime.min.time())
        end = start + timedelta(days=1)
        total = db.scalar(select(func.count(ServerAttack.id)).where(ServerAttack.timestamp >= start, ServerAttack.timestamp < end)) or 0
        critical = db.scalar(
            select(func.count(ServerAttack.id)).where(
                ServerAttack.timestamp >= start, ServerAttack.timestamp < end, ServerAttack.severity == "critica"
            )
        ) or 0
        response.append(TimelinePoint(date=date_key.isoformat(), total_events=total, critical_events=critical))
    return response


@router.get("/alerts", response_model=list[AlertOut], dependencies=[Depends(limited)])
def get_latest_alerts(db: Session = Depends(get_db_session)) -> list[Alert]:
    return list(db.scalars(select(Alert).order_by(Alert.created_at.desc()).limit(20)))


@router.post("/refresh", dependencies=[Depends(limited)])
async def refresh_feeds(db: Session = Depends(get_db_session)) -> dict:
    counts = await sync_all_feeds(db)
    return {"ok": True, "message": "Sincronización global completada.", "counts": counts}
