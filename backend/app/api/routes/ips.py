from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import get_db_session, limited
from app.models import MaliciousIP, ThreatIndicator
from app.schemas.contracts import APIMessage, MaliciousIPOut
from app.services import abuseipdb_service, otx_service, threatfox_service
from app.services.alert_service import create_alert
from app.services.risk_scoring_service import calculate_risk_score

router = APIRouter(prefix="/ips", tags=["IPs maliciosas"])


class IPAnalyzeIn(BaseModel):
    ip: str


@router.get("", response_model=list[MaliciousIPOut], dependencies=[Depends(limited)])
def list_ips(
    db: Session = Depends(get_db_session),
    q: str | None = None,
    severity: str | None = None,
    source: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
) -> list[MaliciousIP]:
    stmt = select(MaliciousIP).order_by(desc(MaliciousIP.last_reported_at))
    if q:
        stmt = stmt.where(MaliciousIP.ip.contains(q))
    if severity:
        stmt = stmt.where(MaliciousIP.severity == severity)
    if source:
        stmt = stmt.where(MaliciousIP.source == source)
    stmt = stmt.limit(limit)
    return list(db.scalars(stmt))


@router.get("/{ip}", response_model=MaliciousIPOut, dependencies=[Depends(limited)])
def get_ip(ip: str, db: Session = Depends(get_db_session)) -> MaliciousIP:
    row = db.scalar(select(MaliciousIP).where(MaliciousIP.ip == ip))
    if not row:
        raise HTTPException(status_code=404, detail="IP no encontrada")
    return row


@router.post("/analyze", response_model=MaliciousIPOut, dependencies=[Depends(limited)])
async def analyze_ip(payload: IPAnalyzeIn, db: Session = Depends(get_db_session)) -> MaliciousIP:
    abuse = await abuseipdb_service.lookup_ip(payload.ip)
    otx = await otx_service.lookup_indicator("IPv4", payload.ip)
    tf = await threatfox_service.search_ioc(payload.ip)

    enrichment = {
        "sources": [src for src in ["AbuseIPDB", "OTX", "ThreatFox"] if src in [abuse.get("source"), otx.get("source"), tf.get("source")]],
        "abuse_score": abuse.get("abuse_score", 0),
        "vt_malicious": 0,
        "source_confidence": 0.8,
        "related_to_c2": any(match.get("threat_type") == "botnet_cc" for match in tf.get("matches", [])),
    }
    risk = calculate_risk_score({"type": "ip", "value": payload.ip}, enrichment)

    row = db.scalar(select(MaliciousIP).where(MaliciousIP.ip == payload.ip))
    if not row:
        row = MaliciousIP(ip=payload.ip)
    row.country = abuse.get("country")
    row.asn = abuse.get("asn")
    row.isp = abuse.get("isp")
    row.abuse_score = float(abuse.get("abuse_score", 0) or 0)
    row.reports_count = int(abuse.get("reports_count", 0) or 0)
    row.categories = abuse.get("categories", [])
    row.source = "AbuseIPDB"
    row.last_reported_at = datetime.fromisoformat(abuse["last_reported_at"].replace("Z", "+00:00")) if abuse.get("last_reported_at") else None
    row.severity = risk["severity"]
    row.raw_data_json = {"abuseipdb": abuse, "otx": otx, "threatfox": tf, "risk": risk}
    db.add(row)

    indicator = ThreatIndicator(
        type="ip",
        value=payload.ip,
        source="multi",
        risk_score=risk["score"],
        severity=risk["severity"],
        first_seen=datetime.utcnow(),
        last_seen=datetime.utcnow(),
        tags=["ip", "ioc"],
        raw_data_json={"abuseipdb": abuse, "otx": otx, "threatfox": tf},
    )
    db.add(indicator)

    db.commit()
    db.refresh(row)

    if risk["severity"] in {"alta", "critica"}:
        create_alert(
            db,
            title="IP maliciosa de riesgo alto detectada",
            description=f"Se analizó {payload.ip} con severidad {risk['severity']}.",
            severity=risk["severity"],
            module="ips",
            related_ioc=payload.ip,
        )

    return row


@router.post("/sync", response_model=APIMessage, dependencies=[Depends(limited)])
async def sync_ips(db: Session = Depends(get_db_session)) -> APIMessage:
    candidates = ["185.220.101.8", "45.9.148.34", "103.167.152.22"]
    for ip in candidates:
        existing = db.scalar(select(MaliciousIP).where(MaliciousIP.ip == ip))
        if existing:
            continue
        abuse = await abuseipdb_service.lookup_ip(ip)
        risk = calculate_risk_score({"type": "ip", "value": ip}, {"sources": ["AbuseIPDB"], "abuse_score": abuse.get("abuse_score", 0)})
        db.add(
            MaliciousIP(
                ip=ip,
                country=abuse.get("country"),
                asn=abuse.get("asn"),
                isp=abuse.get("isp"),
                abuse_score=float(abuse.get("abuse_score", 0) or 0),
                reports_count=int(abuse.get("reports_count", 0) or 0),
                categories=abuse.get("categories", []),
                source=abuse.get("source", "AbuseIPDB"),
                severity=risk["severity"],
                raw_data_json=abuse.get("raw", {}),
            )
        )
    db.commit()
    return APIMessage(message="Sincronización de IPs completada.")

