from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def _severity_from_score(score: float) -> str:
    if score >= 75:
        return "critica"
    if score >= 50:
        return "alta"
    if score >= 25:
        return "media"
    return "baja"


def calculate_risk_score(indicator: dict[str, Any], enrichment_results: dict[str, Any]) -> dict[str, Any]:
    score = 0.0
    reasons: list[str] = []
    actions: list[str] = []

    sources = enrichment_results.get("sources", [])
    if len(sources) >= 3:
        score += 24
        reasons.append("Indicador reportado por múltiples fuentes confiables.")
    elif len(sources) == 2:
        score += 16
        reasons.append("Indicador observado en dos fuentes.")
    elif len(sources) == 1:
        score += 8

    abuse_score = float(enrichment_results.get("abuse_score", 0) or 0)
    score += min(abuse_score * 0.35, 30)
    if abuse_score >= 70:
        reasons.append("Abuse score elevado.")

    vt_malicious = int(enrichment_results.get("vt_malicious", 0) or 0)
    if vt_malicious > 0:
        vt_points = min(vt_malicious * 2.5, 18)
        score += vt_points
        reasons.append("Motores de reputación detectaron actividad maliciosa.")

    if enrichment_results.get("related_to_c2"):
        score += 16
        reasons.append("Posible relación con infraestructura C2.")

    if enrichment_results.get("malware_family"):
        score += 8
        reasons.append("Relacionado con familia de malware conocida.")

    ioc_type = indicator.get("type", "")
    if ioc_type in {"url", "ip"}:
        score += 6
    elif ioc_type in {"sha256", "sha1", "md5"}:
        score += 10

    recent_hours = enrichment_results.get("recent_hours")
    if isinstance(recent_hours, (int, float)) and recent_hours <= 24:
        score += 10
        reasons.append("Detección reciente en las últimas 24h.")

    if enrichment_results.get("seen_in_server_logs"):
        score += 15
        reasons.append("Coincidencia con eventos detectados en logs del servidor.")

    confidence = float(enrichment_results.get("source_confidence", 0.5))
    score += confidence * 8

    score = max(0, min(round(score, 2), 100))
    severity = _severity_from_score(score)

    if severity in {"alta", "critica"}:
        actions.extend(
            [
                "Bloquear el IOC en firewall/WAF/EDR.",
                "Revisar actividad asociada en logs de los últimos 7 días.",
                "Crear caso de seguimiento en el SOC.",
            ]
        )
    elif severity == "media":
        actions.extend(
            [
                "Monitorizar el IOC durante 24-48 horas.",
                "Aplicar reglas de detección adicionales en SIEM.",
            ]
        )
    else:
        actions.append("Mantener en vigilancia pasiva y reevaluar si aparecen nuevas evidencias.")

    if not reasons:
        reasons.append("No hay suficiente contexto, se mantiene evaluación conservadora.")

    return {
        "score": score,
        "severity": severity,
        "reasons": reasons,
        "recommended_actions": actions,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }

