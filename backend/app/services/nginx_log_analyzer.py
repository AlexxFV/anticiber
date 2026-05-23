from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime

LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>[^"]*?) HTTP/[^"]+" (?P<status>\d{3}) \S+ "[^"]*" "(?P<ua>[^"]*)"'
)


@dataclass
class DetectionRule:
    attack_type: str
    severity: str
    pattern: re.Pattern[str]
    reason: str
    recommendation: str


RULES = [
    DetectionRule(
        "path_traversal_probe",
        "alta",
        re.compile(r"\.\./|\.\.%2f|/etc/passwd", re.IGNORECASE),
        "Intento de path traversal detectado en la ruta.",
        "Bloquear IP origen y aplicar normalización de rutas en proxy/WAF.",
    ),
    DetectionRule(
        "sensitive_file_access",
        "alta",
        re.compile(r"/\.env|/\.git|/config|/backup", re.IGNORECASE),
        "Acceso a archivos sensibles o de configuración.",
        "Reforzar reglas de denegación para artefactos sensibles.",
    ),
    DetectionRule(
        "admin_panel_scanning",
        "media",
        re.compile(r"wp-admin|xmlrpc\.php|phpmyadmin|wp-login", re.IGNORECASE),
        "Escaneo de paneles administrativos detectado.",
        "Activar bloqueo geográfico/rate-limit y MFA en paneles.",
    ),
    DetectionRule(
        "sqli_attempt",
        "critica",
        re.compile(r"(union\s+select|'?\s*or\s+1=1|select\s+\*)", re.IGNORECASE),
        "Patrón compatible con intento de SQL Injection.",
        "Aplicar sanitización estricta y reglas WAF anti-SQLi.",
    ),
    DetectionRule(
        "rce_probe",
        "critica",
        re.compile(r"(cmd=|wget|curl|bash|powershell|sh\s+-c)", re.IGNORECASE),
        "Posible intento de ejecución remota de comandos.",
        "Aislar origen, revisar endpoints expuestos y aplicar hardening.",
    ),
]

SUSPICIOUS_UA = re.compile(r"curl|python-requests|sqlmap|nikto|nmap|masscan|zgrab", re.IGNORECASE)


def parse_nginx_line(line: str) -> dict | None:
    match = LOG_PATTERN.search(line.strip())
    if not match:
        return None
    groups = match.groupdict()
    dt = _parse_timestamp(groups["time"])
    return {
        "timestamp": dt,
        "source_ip": groups["ip"],
        "method": groups["method"],
        "path": groups["path"],
        "status_code": int(groups["status"]),
        "user_agent": groups["ua"] if groups["ua"] != "-" else "",
        "raw_log_line": line.strip(),
    }


def analyze_log_lines(lines: list[str]) -> list[dict]:
    events: list[dict] = []
    per_ip_counter: Counter[str] = Counter()
    per_ip_4xx: defaultdict[str, int] = defaultdict(int)

    parsed_entries = [entry for line in lines if (entry := parse_nginx_line(line))]

    for entry in parsed_entries:
        ip = entry["source_ip"]
        path = entry["path"]
        method = entry["method"]
        status = entry["status_code"]
        user_agent = entry["user_agent"] or ""
        per_ip_counter[ip] += 1
        if status in {401, 403, 404}:
            per_ip_4xx[ip] += 1

        for rule in RULES:
            if rule.pattern.search(path):
                events.append(
                    {
                        **entry,
                        "attack_type": rule.attack_type,
                        "detection_reason": rule.reason,
                        "severity": rule.severity,
                        "recommendation": rule.recommendation,
                    }
                )

        if method in {"TRACE", "OPTIONS"} and status >= 400:
            events.append(
                {
                    **entry,
                    "attack_type": "suspicious_http_method",
                    "detection_reason": "Método HTTP inusual en contexto de error.",
                    "severity": "media",
                    "recommendation": "Restringir métodos no necesarios en Nginx.",
                }
            )

        if SUSPICIOUS_UA.search(user_agent) or user_agent.strip() == "":
            events.append(
                {
                    **entry,
                    "attack_type": "suspicious_user_agent",
                    "detection_reason": "User-Agent sospechoso o vacío.",
                    "severity": "media",
                    "recommendation": "Aplicar challenge/rate-limit para agentes automatizados.",
                }
            )

    for ip, count in per_ip_counter.items():
        if count >= 40:
            events.append(
                {
                    "timestamp": datetime.utcnow(),
                    "source_ip": ip,
                    "method": "MULTI",
                    "path": "N/A",
                    "status_code": None,
                    "user_agent": None,
                    "raw_log_line": f"burst_count={count}",
                    "attack_type": "request_flood",
                    "detection_reason": f"Volumen anómalo: {count} peticiones desde la misma IP.",
                    "severity": "alta",
                    "recommendation": "Activar rate-limit y bloqueo temporal por IP.",
                }
            )

        if per_ip_4xx[ip] >= 15:
            events.append(
                {
                    "timestamp": datetime.utcnow(),
                    "source_ip": ip,
                    "method": "MULTI",
                    "path": "N/A",
                    "status_code": None,
                    "user_agent": None,
                    "raw_log_line": f"4xx_count={per_ip_4xx[ip]}",
                    "attack_type": "repeated_4xx_recon",
                    "detection_reason": f"Reconocimiento probable: {per_ip_4xx[ip]} errores 4xx repetidos.",
                    "severity": "media",
                    "recommendation": "Revisar reglas de bloqueo progresivo para actividad de reconocimiento.",
                }
            )

    return events


def _parse_timestamp(raw: str) -> datetime:
    try:
        return datetime.strptime(raw.split(" ")[0], "%d/%b/%Y:%H:%M:%S")
    except ValueError:
        return datetime.utcnow()

