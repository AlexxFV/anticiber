from __future__ import annotations

from datetime import datetime
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import get_db_session, limited
from app.models import MaliciousURL, PhishingCampaign, ThreatIndicator
from app.schemas.contracts import APIMessage, PhishingCampaignOut
from app.services import threatfox_service, virustotal_service
from app.services.heuristics_service import classify_url_threat, normalize_url
from app.services.risk_scoring_service import calculate_risk_score

router = APIRouter(prefix="/phishing", tags=["Phishing"])


class PhishingAnalyzeIn(BaseModel):
    url: str = Field(min_length=4, max_length=2048)
    suspected_brand: str | None = Field(default=None, max_length=120)


def _guess_brand(domain: str, suspected_brand: str | None) -> str:
    if suspected_brand:
        return suspected_brand.strip()
    known_brands = ["microsoft", "google", "apple", "paypal", "amazon", "meta", "facebook", "instagram", "banco", "bbva", "santander"]
    lower_domain = domain.lower()
    for brand in known_brands:
        if brand in lower_domain:
            return brand.title()
    return "Marca no determinada"


@router.get("", response_model=list[PhishingCampaignOut], dependencies=[Depends(limited)])
def list_campaigns(db: Session = Depends(get_db_session), q: str | None = None) -> list[PhishingCampaign]:
    stmt = select(PhishingCampaign).order_by(desc(PhishingCampaign.last_seen))
    if q:
        stmt = stmt.where(PhishingCampaign.brand.contains(q) | PhishingCampaign.domain.contains(q))
    return list(db.scalars(stmt.limit(200)))


@router.get("/{campaign_id}", response_model=PhishingCampaignOut, dependencies=[Depends(limited)])
def get_campaign(campaign_id: int, db: Session = Depends(get_db_session)) -> PhishingCampaign:
    row = db.get(PhishingCampaign, campaign_id)
    if not row:
        raise HTTPException(status_code=404, detail="Campaña no encontrada")
    return row


@router.post("/analyze-url", response_model=PhishingCampaignOut, dependencies=[Depends(limited)])
async def analyze_phishing_url(payload: PhishingAnalyzeIn, db: Session = Depends(get_db_session)) -> PhishingCampaign:
    normalized_url = normalize_url(payload.url)
    parsed = urlparse(normalized_url)
    domain = parsed.netloc
    threat_type, heuristic_reasons = classify_url_threat(normalized_url)
    threatfox = await threatfox_service.search_ioc(normalized_url)
    virustotal = await virustotal_service.lookup("url", normalized_url)
    is_phishing_like = threat_type in {"phishing", "scam"} or any(
        match.get("threat_type") in {"phishing", "scam"} for match in threatfox.get("matches", [])
    )
    risk = calculate_risk_score(
        {"type": "url", "value": normalized_url},
        {
            "sources": ["Heurística local", threatfox.get("source"), virustotal.get("source")],
            "vt_malicious": virustotal.get("malicious", 0),
            "source_confidence": 0.75 if is_phishing_like else 0.55,
            "recent_hours": 1,
        },
    )

    url_row = db.scalar(select(MaliciousURL).where(MaliciousURL.url == normalized_url))
    if not url_row:
        url_row = MaliciousURL(url=normalized_url)
    url_row.domain = domain
    url_row.status = "desconocido"
    url_row.threat_type = "phishing" if is_phishing_like else threat_type
    url_row.tags = ["phishing-review", "manual"]
    url_row.source = "manual+multi"
    url_row.first_seen = url_row.first_seen or datetime.utcnow()
    url_row.last_seen = datetime.utcnow()
    url_row.severity = risk["severity"]
    url_row.raw_data_json = {"threatfox": threatfox, "virustotal": virustotal, "heuristic_reasons": heuristic_reasons, "risk": risk}
    db.add(url_row)

    campaign = db.scalar(select(PhishingCampaign).where(PhishingCampaign.url == normalized_url))
    if not campaign:
        campaign = PhishingCampaign(url=normalized_url)
    campaign.brand = _guess_brand(domain, payload.suspected_brand)
    campaign.domain = domain
    campaign.status = "sospechosa" if risk["severity"] in {"baja", "media"} else "activa"
    campaign.source = "analisis_manual"
    campaign.first_seen = campaign.first_seen or datetime.utcnow()
    campaign.last_seen = datetime.utcnow()
    campaign.verification_status = "analizada"
    campaign.severity = risk["severity"]
    campaign.raw_data_json = {"url_analysis": url_row.raw_data_json, "risk": risk}
    db.add(campaign)
    db.add(
        ThreatIndicator(
            type="url",
            value=normalized_url,
            source="phishing_manual",
            risk_score=risk["score"],
            severity=risk["severity"],
            first_seen=datetime.utcnow(),
            last_seen=datetime.utcnow(),
            tags=["phishing", "manual"],
            raw_data_json={"risk": risk, "domain": domain},
        )
    )
    db.commit()
    db.refresh(campaign)
    return campaign


@router.post("/sync", response_model=APIMessage, dependencies=[Depends(limited)])
def sync_campaigns(db: Session = Depends(get_db_session)) -> APIMessage:
    phishing_like_urls = db.scalars(select(MaliciousURL).where(MaliciousURL.threat_type.in_(["phishing", "scam"])).limit(100))
    created = 0
    for item in phishing_like_urls:
        domain = item.domain or "desconocido"
        exists = db.scalar(select(PhishingCampaign).where(PhishingCampaign.url == item.url))
        if exists:
            continue
        db.add(
            PhishingCampaign(
                brand="Marca no determinada",
                domain=domain,
                url=item.url,
                status="activa" if item.status == "online" else "monitorizada",
                source=item.source,
                first_seen=item.first_seen or datetime.utcnow(),
                last_seen=item.last_seen or datetime.utcnow(),
                verification_status="pendiente",
                severity=item.severity,
                raw_data_json={"from_url_module": True},
            )
        )
        created += 1
    db.commit()
    return APIMessage(message=f"Sincronización completada. Campañas nuevas creadas: {created}. Si el contador es 0, analiza una URL manualmente para generar una campaña visible.")
