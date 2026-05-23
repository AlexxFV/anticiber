from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import (
    Alert,
    C2Server,
    MalwareSample,
    MaliciousIP,
    MaliciousURL,
    OSINTFinding,
    OSINTWatch,
    PhishingCampaign,
    ServerAttack,
)


def seed_demo_data(db: Session) -> None:
    has_ips = db.scalar(select(MaliciousIP.id).limit(1))
    if has_ips:
        return

    now = datetime.utcnow()
    ips = [
        MaliciousIP(
            ip="185.220.101.8",
            country="DE",
            asn="AS24940",
            isp="Hetzner Online GmbH",
            abuse_score=92,
            reports_count=143,
            categories=["bruteforce", "scanner"],
            source="AbuseIPDB",
            last_reported_at=now - timedelta(hours=3),
            severity="critica",
            raw_data_json={"demo": True},
        ),
        MaliciousIP(
            ip="45.9.148.34",
            country="NL",
            asn="AS9009",
            isp="M247",
            abuse_score=68,
            reports_count=44,
            categories=["phishing", "malware"],
            source="ThreatFox",
            last_reported_at=now - timedelta(hours=9),
            severity="alta",
            raw_data_json={"demo": True},
        ),
    ]
    db.add_all(ips)

    urls = [
        MaliciousURL(
            url="http://login-m365-verification.example-update.cc/auth",
            domain="example-update.cc",
            status="online",
            threat_type="phishing",
            malware_family=None,
            tags=["m365", "credential-harvesting"],
            source="URLhaus",
            first_seen=now - timedelta(days=1),
            last_seen=now - timedelta(hours=2),
            severity="alta",
            raw_data_json={"demo": True},
        ),
        MaliciousURL(
            url="https://cdn-updater-security.examplehost.top/payload.bin",
            domain="examplehost.top",
            status="online",
            threat_type="payload",
            malware_family="RedLine",
            tags=["stealer", "loader"],
            source="ThreatFox",
            first_seen=now - timedelta(days=2),
            last_seen=now - timedelta(hours=1),
            severity="critica",
            raw_data_json={"demo": True},
        ),
    ]
    db.add_all(urls)

    phishing = [
        PhishingCampaign(
            brand="Microsoft 365",
            domain="microsoft-auth-secure-check.net",
            url="https://microsoft-auth-secure-check.net/login",
            status="activa",
            source="OTX",
            first_seen=now - timedelta(days=2),
            last_seen=now - timedelta(hours=1),
            verification_status="verificada",
            severity="critica",
            raw_data_json={"demo": True},
        ),
        PhishingCampaign(
            brand="Banco Santander",
            domain="santander-alerta-clientes.com",
            url="https://santander-alerta-clientes.com/validacion",
            status="activa",
            source="ThreatFox",
            first_seen=now - timedelta(days=1),
            last_seen=now - timedelta(hours=6),
            verification_status="pendiente",
            severity="alta",
            raw_data_json={"demo": True},
        ),
    ]
    db.add_all(phishing)

    c2_list = [
        C2Server(
            host="91.92.109.17",
            ip="91.92.109.17",
            port=443,
            protocol="https",
            malware_family="QakBot",
            botnet="QakBot",
            status="activo",
            source="Feodo Tracker",
            first_seen=now - timedelta(days=4),
            last_seen=now - timedelta(hours=5),
            country="RU",
            asn="AS12389",
            severity="critica",
            raw_data_json={"demo": True},
        ),
        C2Server(
            host="xworm-control-panel.example.onion",
            domain="xworm-control-panel.example.onion",
            port=8080,
            protocol="http",
            malware_family="XWorm",
            botnet="XWorm",
            status="activo",
            source="ThreatFox",
            first_seen=now - timedelta(days=3),
            last_seen=now - timedelta(hours=4),
            country="N/A",
            asn="N/A",
            severity="alta",
            raw_data_json={"demo": True},
        ),
    ]
    db.add_all(c2_list)

    attacks = [
        ServerAttack(
            timestamp=now - timedelta(minutes=70),
            source_ip="45.9.148.34",
            method="GET",
            path="/.env",
            status_code=404,
            user_agent="curl/7.88.1",
            attack_type="path_traversal_probe",
            detection_reason="Acceso a ruta sensible .env",
            severity="alta",
            recommendation="Bloquear IP y reforzar reglas WAF para rutas sensibles.",
            raw_log_line='45.9.148.34 - - [..] "GET /.env HTTP/1.1" 404 153 "-" "curl/7.88.1"',
        ),
        ServerAttack(
            timestamp=now - timedelta(minutes=45),
            source_ip="185.220.101.8",
            method="POST",
            path="/wp-login.php",
            status_code=403,
            user_agent="Mozilla/5.0",
            attack_type="bruteforce",
            detection_reason="Múltiples intentos de acceso a wp-login/wp-admin.",
            severity="media",
            recommendation="Aplicar rate limiting por IP y MFA en paneles de administración.",
            raw_log_line='185.220.101.8 - - [..] "POST /wp-login.php HTTP/1.1" 403 210 "-" "Mozilla/5.0"',
        ),
    ]
    db.add_all(attacks)

    watch = OSINTWatch(
        target_type="dominio",
        target_value="empresa-demo.com",
        organization="Empresa Demo",
        notes="Vigilancia básica de menciones y repositorios públicos",
        enabled=True,
    )
    db.add(watch)
    db.flush()

    findings = [
        OSINTFinding(
            watch_id=watch.id,
            finding_type="github_exposure",
            title="Repositorio público con referencia a token",
            description="Se detectó string similar a API key en commit histórico. Verificar revocación.",
            source="GitHub",
            url="https://github.com/example/public-repo",
            severity="alta",
            raw_data_json={"demo": True},
        ),
        OSINTFinding(
            watch_id=watch.id,
            finding_type="breach_mention",
            title="Mención pública de posible fuga de datos",
            description="Foro OSINT reporta credenciales antiguas asociadas al dominio.",
            source="OSINT Feed",
            url="https://example-osint-feed.local/report/123",
            severity="media",
            raw_data_json={"demo": True},
        ),
    ]
    db.add_all(findings)

    malware = [
        MalwareSample(
            sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            sha1="da39a3ee5e6b4b0d3255bfef95601890afd80709",
            md5="d41d8cd98f00b204e9800998ecf8427e",
            signature="RedLine.Stealer",
            family="RedLine",
            file_type="exe",
            tags=["stealer", "windows"],
            reporter="abuse.ch",
            first_seen=now - timedelta(hours=8),
            source="MalwareBazaar",
            external_links={"malwarebazaar": "https://bazaar.abuse.ch/sample/000000"},
            severity="critica",
            raw_data_json={"demo": True},
        )
    ]
    db.add_all(malware)

    alerts = [
        Alert(
            title="IOC crítico detectado en URL",
            description="URL con payload RedLine sigue online y se mantiene activa.",
            severity="critica",
            module="urls",
            related_ioc="https://cdn-updater-security.examplehost.top/payload.bin",
            status="abierta",
        ),
        Alert(
            title="Actividad sospechosa en Nginx",
            description="Múltiples accesos a rutas sensibles detectados en 15 minutos.",
            severity="alta",
            module="server-logs",
            related_ioc="45.9.148.34",
            status="abierta",
        ),
    ]
    db.add_all(alerts)

    db.commit()

