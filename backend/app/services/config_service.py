from __future__ import annotations

from datetime import datetime
import os

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import UserConfig

settings = get_settings()

INTEGRATIONS_INFO: dict[str, dict[str, str]] = {
    "abuseipdb": {"description": "Base de datos de IPs maliciosas.", "limit_info": "~1000 consultas/día"},
    "otx": {"description": "Threat Intelligence global (AlienVault OTX).", "limit_info": "Según plan OTX"},
    "virustotal": {"description": "Análisis de reputación IOC.", "limit_info": "Plan gratuito: ~4 consultas/min"},
    "malwarebazaar": {"description": "Muestras de malware y metadatos.", "limit_info": "Cuotas públicas abuse.ch"},
    "threatfox": {"description": "IOC feed comunitario de abuse.ch.", "limit_info": "Auth-Key requerido, fair use"},
    "groq": {"description": "Análisis IA defensivo de IOCs.", "limit_info": "Según plan Groq"},
}

ENV_BINDINGS = {
    "abuseipdb": ("ABUSEIPDB_API_KEY", "abuseipdb_api_key"),
    "otx": ("OTX_API_KEY", "otx_api_key"),
    "virustotal": ("VIRUSTOTAL_API_KEY", "virustotal_api_key"),
    "malwarebazaar": ("MALWAREBAZAAR_API_KEY", "malwarebazaar_api_key"),
    "threatfox": ("THREATFOX_API_KEY", "threatfox_api_key"),
    "groq": ("GROQ_API_KEY", "groq_api_key"),
}


def _env_key(service: str) -> str:
    mapping = {
        "abuseipdb": settings.abuseipdb_api_key,
        "otx": settings.otx_api_key,
        "virustotal": settings.virustotal_api_key,
        "malwarebazaar": settings.malwarebazaar_api_key,
        "threatfox": settings.threatfox_api_key,
        "groq": settings.groq_api_key,
    }
    return mapping.get(service, "")


def get_or_create_service_config(db: Session, service_name: str) -> UserConfig:
    config = db.scalar(select(UserConfig).where(UserConfig.service_name == service_name))
    if config:
        return config
    config = UserConfig(service_name=service_name, enabled=False, status="desconocido", api_key_encrypted=None)
    db.add(config)
    db.commit()
    db.refresh(config)
    return config


def list_integrations_status(db: Session) -> list[dict]:
    result = []
    for service_name, info in INTEGRATIONS_INFO.items():
        config = get_or_create_service_config(db, service_name)
        configured = bool(config.api_key_encrypted) or bool(_env_key(service_name))
        result.append(
            {
                "service_name": service_name,
                "description": info["description"],
                "enabled": config.enabled,
                "configured": configured,
                "status": config.status,
                "limit_info": info["limit_info"],
                "last_test_at": config.last_test_at,
            }
        )
    return result


def update_integration_config(db: Session, service_name: str, api_key: str | None, enabled: bool) -> UserConfig:
    config = get_or_create_service_config(db, service_name)
    config.enabled = enabled
    if api_key is not None:
        config.api_key_encrypted = api_key.strip() or None
    config.updated_at = datetime.utcnow()
    db.add(config)
    db.commit()
    db.refresh(config)
    return config


def apply_stored_configs_to_runtime(db: Session) -> None:
    for service_name, (env_name, attr_name) in ENV_BINDINGS.items():
        config = db.scalar(select(UserConfig).where(UserConfig.service_name == service_name))
        if not config or not config.enabled or not config.api_key_encrypted:
            continue
        key_value = config.api_key_encrypted.strip()
        if not key_value:
            continue
        os.environ[env_name] = key_value
        setattr(settings, attr_name, key_value)
