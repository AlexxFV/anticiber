from __future__ import annotations

from urllib.parse import urlparse


def normalize_url(raw: str) -> str:
    value = raw.strip()
    if not value:
        return value
    if value.startswith(("http://", "https://")):
        return value
    return f"http://{value}"


def classify_url_threat(url: str) -> tuple[str, list[str]]:
    parsed = urlparse(url)
    full = f"{parsed.netloc}{parsed.path}{parsed.query}".lower()
    reasons: list[str] = []

    if any(token in full for token in ["login", "verify", "auth", "secure", "update-account", "password"]):
        reasons.append("Patrones típicos de phishing en URL.")
    if any(token in full for token in [".zip", ".exe", ".dll", "payload", "dropper", "download"]):
        reasons.append("Patrones típicos de entrega de payload.")
    if any(token in full for token in ["c2", "gate", "panel", "command"]):
        reasons.append("Patrones compatibles con infraestructura C2.")
    if parsed.hostname and parsed.hostname.count("-") >= 3:
        reasons.append("Dominio potencialmente generado/sospechoso.")

    if any("C2" in reason for reason in reasons):
        return "c2", reasons
    if any("payload" in reason.lower() for reason in reasons):
        return "payload", reasons
    if any("phishing" in reason.lower() for reason in reasons):
        return "phishing", reasons
    return "malware", reasons

