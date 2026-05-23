from __future__ import annotations

from typing import Any

import httpx

from app.core.config import get_settings

settings = get_settings()


SYSTEM_PROMPT = """Eres un analista senior de inteligencia de amenazas defensiva.
Tu salida debe ser exclusivamente defensiva y legal.
No generes instrucciones ofensivas, explotación, malware ni evasión.
Devuelve un resumen profesional para un SOC en español."""


def is_configured() -> bool:
    return bool(settings.groq_api_key)


async def test_connection() -> dict[str, Any]:
    if not is_configured():
        return {"status": "sin_configurar", "ok": False}
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(
                "https://api.groq.com/openai/v1/models",
                headers={"Authorization": f"Bearer {settings.groq_api_key}"},
            )
            return {"status": "ok" if resp.is_success else "error", "ok": resp.is_success}
    except Exception:
        return {"status": "error", "ok": False}


async def generate_ioc_analysis(payload: dict[str, Any]) -> str:
    if not settings.groq_api_key:
        return _fallback_analysis(payload)

    body = {
        "model": settings.groq_model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": _build_user_prompt(payload)},
        ],
        "temperature": 0.2,
        "max_tokens": 1000,
    }
    headers = {"Authorization": f"Bearer {settings.groq_api_key}", "Content-Type": "application/json"}
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post("https://api.groq.com/openai/v1/chat/completions", json=body, headers=headers)
            resp.raise_for_status()
            return resp.json()["choices"][0]["message"]["content"]
    except Exception:
        return _fallback_analysis(payload)


def _build_user_prompt(payload: dict[str, Any]) -> str:
    return (
        "Analiza este IOC para contexto defensivo.\n"
        f"IOC: {payload.get('ioc')}\n"
        f"Tipo: {payload.get('ioc_type')}\n"
        f"Riesgo preliminar: {payload.get('risk')}\n"
        f"Fuentes: {payload.get('sources')}\n"
        f"Evidencias: {payload.get('evidence')}\n"
        f"Logs relacionados: {payload.get('logs')}\n"
        "Estructura requerida: resumen ejecutivo, nivel de riesgo, evidencias, hipótesis defensiva,"
        " recomendaciones, acciones SOC, limitaciones."
    )


def _fallback_analysis(payload: dict[str, Any]) -> str:
    return (
        "Resumen ejecutivo: IOC evaluado con análisis básico por falta de integración IA activa.\n"
        f"Tipo IOC: {payload.get('ioc_type')} | Valor: {payload.get('ioc')}\n"
        f"Riesgo: {payload.get('risk')}\n"
        "Evidencias: revisión de fuentes disponibles y coincidencias locales.\n"
        "Hipótesis defensiva: posible actividad maliciosa que requiere validación contextual.\n"
        "Recomendaciones: monitorizar, bloquear según severidad y ampliar telemetría en SIEM/EDR.\n"
        "Acciones SOC: triage, correlación con activos críticos, revisión de persistencia.\n"
        "Limitaciones: ausencia de análisis LLM externo y cobertura parcial de feeds."
    )
