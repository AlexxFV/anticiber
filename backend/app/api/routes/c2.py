from __future__ import annotations

from datetime import datetime
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import get_db_session, limited
from app.models import C2Server, ThreatIndicator
from app.schemas.contracts import APIMessage, C2ServerOut
from app.services import feodo_service, threatfox_service
from app.services.risk_scoring_service import calculate_risk_score

router = APIRouter(prefix="/c2", tags=["Botnets/C2"])


class C2AnalyzeIn(BaseModel):
    host: str = Field(min_length=3, max_length=512)


def _normalize_host(value: str) -> str:
    stripped = value.strip()
    parsed = urlparse(stripped if "://" in stripped else f"scheme://{stripped}")
    host = parsed.hostname or stripped
    return host.strip().lower()


@router.get("", response_model=list[C2ServerOut], dependencies=[Depends(limited)])
def list_c2(db: Session = Depends(get_db_session), family: str | None = None) -> list[C2Server]:
    stmt = select(C2Server).order_by(desc(C2Server.last_seen))
    if family:
        stmt = stmt.where(C2Server.malware_family.contains(family))
    return list(db.scalars(stmt.limit(300)))


@router.get("/{c2_id}", response_model=C2ServerOut, dependencies=[Depends(limited)])
def get_c2(c2_id: int, db: Session = Depends(get_db_session)) -> C2Server:
    row = db.get(C2Server, c2_id)
    if not row:
        raise HTTPException(status_code=404, detail="Registro C2 no encontrado")
    return row


@router.post("/analyze-host", response_model=C2ServerOut, dependencies=[Depends(limited)])
async def analyze_c2_host(payload: C2AnalyzeIn, db: Session = Depends(get_db_session)) -> C2Server:
    host = _normalize_host(payload.host)
    threatfox = await threatfox_service.search_ioc(host)
    matches = threatfox.get("matches", [])
    malware_family = next((match.get("malware") for match in matches if match.get("malware")), None)
    is_c2 = any(match.get("threat_type") == "botnet_cc" for match in matches) or any(
        token in host for token in ["c2", "gate", "panel", "bot", "command", "xworm", "qakbot", "emotet"]
    )
    risk = calculate_risk_score(
        {"type": "domain", "value": host},
        {
            "sources": [threatfox.get("source"), "Heurística local"],
            "related_to_c2": is_c2,
            "malware_family": malware_family,
            "source_confidence": 0.8 if matches else 0.6,
            "recent_hours": 4,
        },
    )
    row = db.scalar(select(C2Server).where(C2Server.host == host))
    if not row:
        row = C2Server(host=host)
    row.ip = host if host.replace(".", "").isdigit() else None
    row.domain = None if row.ip else host
    row.port = row.port or 443
    row.protocol = row.protocol or "tcp"
    row.malware_family = malware_family or ("win.xworm" if is_c2 else "sin_confirmar")
    row.botnet = malware_family or ("posible_c2" if is_c2 else "sin_confirmar")
    row.status = "sospechoso" if risk["severity"] in {"baja", "media"} else "activo"
    row.source = "analisis_manual"
    row.first_seen = row.first_seen or datetime.utcnow()
    row.last_seen = datetime.utcnow()
    row.severity = risk["severity"]
    row.raw_data_json = {"threatfox": threatfox, "risk": risk, "heuristic_c2": is_c2}
    db.add(row)
    db.add(
        ThreatIndicator(
            type="domain" if not row.ip else "ip",
            value=host,
            source="c2_manual",
            risk_score=risk["score"],
            severity=risk["severity"],
            first_seen=datetime.utcnow(),
            last_seen=datetime.utcnow(),
            tags=["c2", "manual"],
            raw_data_json={"risk": risk, "threatfox": threatfox},
        )
    )
    db.commit()
    db.refresh(row)
    return row


@router.post("/sync", response_model=APIMessage, dependencies=[Depends(limited)])
async def sync_c2(db: Session = Depends(get_db_session)) -> APIMessage:
    feodo = await feodo_service.fetch_c2_servers(limit=120)
    created = 0
    for item in feodo:
        if not item.get("host"):
            continue
        exists = db.scalar(select(C2Server).where(C2Server.host == item["host"]))
        if exists:
            continue
        db.add(
            C2Server(
                host=item["host"],
                ip=item.get("ip"),
                domain=item.get("domain"),
                port=item.get("port"),
                protocol=item.get("protocol"),
                malware_family=item.get("malware_family"),
                botnet=item.get("botnet"),
                status=item.get("status", "activo"),
                source=item.get("source", "Feodo Tracker"),
                first_seen=datetime.utcnow(),
                last_seen=datetime.utcnow(),
                country=item.get("country"),
                asn=item.get("asn"),
                severity="critica",
                raw_data_json=item.get("raw", {}),
            )
        )
        created += 1

    threatfox_probe = await threatfox_service.search_ioc("botnet")
    for match in threatfox_probe.get("matches", [])[:20]:
        host = match.get("ioc")
        if not host:
            continue
        exists = db.scalar(select(C2Server).where(C2Server.host == host))
        if exists:
            continue
        db.add(
            C2Server(
                host=host,
                ip=host,
                port=443,
                protocol="tcp",
                malware_family=match.get("malware"),
                botnet=match.get("malware"),
                status="activo",
                source="ThreatFox",
                first_seen=datetime.utcnow(),
                last_seen=datetime.utcnow(),
                severity="alta",
                raw_data_json=match,
            )
        )
        created += 1
    db.commit()
    return APIMessage(message=f"Sincronización C2 completada. Registros nuevos: {created}. Si el contador es 0, analiza un host manualmente para generar una evidencia visible.")
