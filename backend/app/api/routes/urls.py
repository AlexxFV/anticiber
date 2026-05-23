from __future__ import annotations

from datetime import datetime
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import get_db_session, limited
from app.models import MaliciousURL, ThreatIndicator
from app.schemas.contracts import APIMessage, MaliciousURLOut
from app.services.heuristics_service import classify_url_threat, normalize_url
from app.services import threatfox_service, urlhaus_service, virustotal_service
from app.services.alert_service import create_alert
from app.services.risk_scoring_service import calculate_risk_score

router = APIRouter(prefix="/urls", tags=["URLs maliciosas"])


class URLAnalyzeIn(BaseModel):
    url: str


@router.get("", response_model=list[MaliciousURLOut], dependencies=[Depends(limited)])
def list_urls(
    db: Session = Depends(get_db_session),
    domain: str | None = None,
    status: str | None = None,
    threat_type: str | None = None,
    q: str | None = None,
    limit: int = Query(default=200, ge=1, le=1000),
) -> list[MaliciousURL]:
    stmt = select(MaliciousURL).order_by(desc(MaliciousURL.last_seen))
    if domain:
        stmt = stmt.where(MaliciousURL.domain.contains(domain))
    if status:
        stmt = stmt.where(MaliciousURL.status == status)
    if threat_type:
        stmt = stmt.where(MaliciousURL.threat_type == threat_type)
    if q:
        stmt = stmt.where(MaliciousURL.url.contains(q))
    return list(db.scalars(stmt.limit(limit)))


@router.get("/{url_id}", response_model=MaliciousURLOut, dependencies=[Depends(limited)])
def get_url(url_id: int, db: Session = Depends(get_db_session)) -> MaliciousURL:
    row = db.get(MaliciousURL, url_id)
    if not row:
        raise HTTPException(status_code=404, detail="URL no encontrada")
    return row


@router.post("/analyze", response_model=MaliciousURLOut, dependencies=[Depends(limited)])
async def analyze_url(payload: URLAnalyzeIn, db: Session = Depends(get_db_session)) -> MaliciousURL:
    normalized_url = normalize_url(payload.url)
    parsed = urlparse(normalized_url)
    domain = parsed.netloc
    heuristic_type, heuristic_reasons = classify_url_threat(normalized_url)
    tf = await threatfox_service.search_ioc(normalized_url)
    vt = await virustotal_service.lookup("url", normalized_url)

    enrichment = {
        "sources": [src for src in [tf.get("source"), vt.get("source"), "Heurística local"] if src],
        "vt_malicious": vt.get("malicious", 0),
        "malware_family": next((m.get("malware") for m in tf.get("matches", []) if m.get("malware")), None),
        "recent_hours": 1,
        "source_confidence": 0.7,
    }
    risk = calculate_risk_score({"type": "url", "value": normalized_url}, enrichment)
    row = db.scalar(select(MaliciousURL).where(MaliciousURL.url == normalized_url))
    if not row:
        row = MaliciousURL(url=normalized_url)
    row.domain = domain
    row.status = "desconocido"
    row.threat_type = next((m.get("threat_type") for m in tf.get("matches", []) if m.get("threat_type")), heuristic_type)
    row.malware_family = enrichment["malware_family"]
    row.tags = ["analizada", "heuristica"] + (["threatfox"] if tf.get("matches") else [])
    row.source = "multi"
    row.first_seen = row.first_seen or datetime.utcnow()
    row.last_seen = datetime.utcnow()
    row.severity = risk["severity"]
    row.raw_data_json = {"threatfox": tf, "virustotal": vt, "risk": risk, "heuristic_reasons": heuristic_reasons}
    db.add(row)
    db.add(
        ThreatIndicator(
            type="url",
            value=normalized_url,
            source="multi",
            risk_score=risk["score"],
            severity=risk["severity"],
            first_seen=datetime.utcnow(),
            last_seen=datetime.utcnow(),
            tags=["url"],
            raw_data_json={"threatfox": tf, "virustotal": vt},
        )
    )
    db.commit()
    db.refresh(row)

    if risk["severity"] in {"alta", "critica"}:
        create_alert(
            db,
            title="URL maliciosa prioritaria detectada",
            description=f"URL analizada con severidad {risk['severity']}.",
            severity=risk["severity"],
            module="urls",
            related_ioc=normalized_url,
        )
    return row


@router.post("/sync", response_model=APIMessage, dependencies=[Depends(limited)])
async def sync_urls(db: Session = Depends(get_db_session)) -> APIMessage:
    rows = await urlhaus_service.fetch_recent_urls(limit=120)
    for item in rows:
        if not item.get("url"):
            continue
        exists = db.scalar(select(MaliciousURL).where(MaliciousURL.url == item["url"]))
        if exists:
            continue
        db.add(
            MaliciousURL(
                url=item["url"],
                domain=item.get("domain"),
                status=item.get("status", "desconocido"),
                threat_type=item.get("threat_type"),
                malware_family=item.get("malware_family"),
                tags=item.get("tags", []),
                source=item.get("source", "URLhaus"),
                first_seen=datetime.utcnow(),
                last_seen=datetime.utcnow(),
                severity="alta" if item.get("status") == "online" else "media",
                raw_data_json=item.get("raw", {}),
            )
        )
    db.commit()
    return APIMessage(message="Sincronización de URLs completada.")
