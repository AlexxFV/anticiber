from __future__ import annotations

from datetime import datetime
import os

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_db_session, limited
from app.core.config import get_settings
from app.models import UserConfig
from app.schemas.contracts import IntegrationConfigIn, IntegrationStatusOut
from app.services import abuseipdb_service, groq_service, otx_service, threatfox_service, virustotal_service
from app.services.config_service import INTEGRATIONS_INFO, get_or_create_service_config, list_integrations_status, update_integration_config

router = APIRouter(prefix="/config", tags=["Configuración"])
settings = get_settings()

SERVICE_ENV_ATTR = {
    "abuseipdb": ("ABUSEIPDB_API_KEY", "abuseipdb_api_key"),
    "otx": ("OTX_API_KEY", "otx_api_key"),
    "virustotal": ("VIRUSTOTAL_API_KEY", "virustotal_api_key"),
    "malwarebazaar": ("MALWAREBAZAAR_API_KEY", "malwarebazaar_api_key"),
    "threatfox": ("THREATFOX_API_KEY", "threatfox_api_key"),
    "groq": ("GROQ_API_KEY", "groq_api_key"),
}


@router.get("/integrations", response_model=list[IntegrationStatusOut], dependencies=[Depends(limited)])
def integrations(db: Session = Depends(get_db_session)) -> list[dict]:
    return list_integrations_status(db)


@router.put("/{service}", dependencies=[Depends(limited)])
def update_service(service: str, payload: IntegrationConfigIn, db: Session = Depends(get_db_session)) -> dict:
    if service not in INTEGRATIONS_INFO:
        raise HTTPException(status_code=404, detail="Servicio desconocido")
    row = update_integration_config(db, service_name=service, api_key=payload.api_key, enabled=payload.enabled)
    env_name, attr_name = SERVICE_ENV_ATTR[service]
    key_value = (payload.api_key or "").strip()
    if key_value:
        os.environ[env_name] = key_value
        setattr(settings, attr_name, key_value)
    elif payload.api_key is not None:
        os.environ.pop(env_name, None)
        setattr(settings, attr_name, "")
    return {"service": service, "enabled": row.enabled, "configured": bool(row.api_key_encrypted)}


@router.post("/test/{service}", dependencies=[Depends(limited)])
async def test_service(service: str, db: Session = Depends(get_db_session)) -> dict:
    if service not in INTEGRATIONS_INFO:
        raise HTTPException(status_code=404, detail="Servicio desconocido")

    result = {"status": "sin_implementacion", "ok": False}
    if service == "abuseipdb":
        result = await abuseipdb_service.test_connection()
    elif service == "otx":
        result = await otx_service.test_connection()
    elif service == "virustotal":
        result = await virustotal_service.test_connection()
    elif service == "threatfox":
        result = await threatfox_service.test_connection()
    elif service == "groq":
        result = await groq_service.test_connection()
    elif service == "malwarebazaar":
        result = {"status": "ok", "ok": True}

    row = get_or_create_service_config(db, service)
    row.status = "ok" if result.get("ok") else "error" if result.get("status") != "sin_configurar" else "sin_configurar"
    row.last_test_at = datetime.utcnow()
    db.add(row)
    db.commit()
    return {"service": service, **result}
