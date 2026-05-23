from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import get_db_session, limited
from app.models import IOCAnalysis, ServerAttack
from app.schemas.contracts import IOCAnalysisOut, IOCAnalyzeIn
from app.services import abuseipdb_service, groq_service, malwarebazaar_service, otx_service, threatfox_service, virustotal_service
from app.services.risk_scoring_service import calculate_risk_score
from app.utils.ioc_utils import detect_ioc_type

router = APIRouter(prefix="/ioc", tags=["Analizador IA"])


@router.post("/analyze", response_model=IOCAnalysisOut, dependencies=[Depends(limited)])
async def analyze_ioc(payload: IOCAnalyzeIn, db: Session = Depends(get_db_session)) -> IOCAnalysis:
    ioc_type = detect_ioc_type(payload.value)
    sources_used: list[str] = []
    evidence: dict = {}

    if ioc_type == "ip":
        abuse = await abuseipdb_service.lookup_ip(payload.value)
        evidence["abuseipdb"] = abuse
        sources_used.append("AbuseIPDB")
    else:
        abuse = {}

    otx_type = "domain" if ioc_type == "domain" else "IPv4" if ioc_type == "ip" else "url" if ioc_type == "url" else "file"
    otx = await otx_service.lookup_indicator(otx_type, payload.value)
    evidence["otx"] = otx
    sources_used.append("OTX")

    tf = await threatfox_service.search_ioc(payload.value)
    evidence["threatfox"] = tf
    sources_used.append("ThreatFox")

    vt = await virustotal_service.lookup(ioc_type, payload.value)
    evidence["virustotal"] = vt
    if vt.get("source"):
        sources_used.append("VirusTotal")

    mb = {}
    if ioc_type in {"md5", "sha1", "sha256"}:
        mb = await malwarebazaar_service.lookup_hash(payload.value)
        evidence["malwarebazaar"] = mb
        sources_used.append("MalwareBazaar")

    related_logs = list(
        db.scalars(
            select(ServerAttack)
            .where((ServerAttack.source_ip == payload.value) | (ServerAttack.path.contains(payload.value)))
            .order_by(desc(ServerAttack.timestamp))
            .limit(20)
        )
    )
    has_logs = bool(related_logs)

    enrichment = {
        "sources": list(set(sources_used)),
        "abuse_score": abuse.get("abuse_score", 0),
        "vt_malicious": vt.get("malicious", 0),
        "related_to_c2": any(m.get("threat_type") == "botnet_cc" for m in tf.get("matches", [])),
        "malware_family": next((m.get("malware") for m in tf.get("matches", []) if m.get("malware")), None),
        "seen_in_server_logs": has_logs,
        "source_confidence": 0.75,
    }
    risk = calculate_risk_score({"type": ioc_type, "value": payload.value}, enrichment)

    ai_text = await groq_service.generate_ioc_analysis(
        {
            "ioc": payload.value,
            "ioc_type": ioc_type,
            "risk": risk,
            "sources": sources_used,
            "evidence": evidence,
            "logs": [
                {"timestamp": str(log.timestamp), "ip": log.source_ip, "path": log.path, "attack_type": log.attack_type}
                for log in related_logs
            ],
        }
    )

    row = IOCAnalysis(
        ioc_type=ioc_type,
        ioc_value=payload.value,
        risk_score=risk["score"],
        severity=risk["severity"],
        sources_used=list(set(sources_used)),
        ai_summary=ai_text,
        recommendations=risk["recommended_actions"],
        raw_results_json={"sources": evidence, "risk": risk},
        created_at=datetime.utcnow(),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


@router.get("/history", response_model=list[IOCAnalysisOut], dependencies=[Depends(limited)])
def ioc_history(db: Session = Depends(get_db_session), limit: int = 100) -> list[IOCAnalysis]:
    return list(db.scalars(select(IOCAnalysis).order_by(desc(IOCAnalysis.created_at)).limit(limit)))


@router.get("/{analysis_id}", response_model=IOCAnalysisOut, dependencies=[Depends(limited)])
def get_ioc_analysis(analysis_id: int, db: Session = Depends(get_db_session)) -> IOCAnalysis:
    row = db.get(IOCAnalysis, analysis_id)
    if not row:
        raise HTTPException(status_code=404, detail="Análisis no encontrado")
    return row

