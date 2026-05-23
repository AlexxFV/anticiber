from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import C2Server, MalwareSample, MaliciousIP, MaliciousURL, PhishingCampaign
from app.services import abuseipdb_service, feodo_service, malwarebazaar_service, urlhaus_service
from app.services.risk_scoring_service import calculate_risk_score


async def sync_all_feeds(db: Session) -> dict[str, int]:
    counts = {"ips": 0, "urls": 0, "phishing": 0, "c2": 0, "malware": 0}

    url_rows = await urlhaus_service.fetch_recent_urls(limit=250)
    for item in url_rows:
        url = item.get("url")
        if not url:
            continue
        exists = db.scalar(select(MaliciousURL).where(MaliciousURL.url == url))
        if exists:
            continue
        row = MaliciousURL(
            url=url,
            domain=item.get("domain"),
            status=item.get("status", "desconocido"),
            threat_type=item.get("threat_type"),
            malware_family=item.get("malware_family"),
            tags=item.get("tags", []),
            source=item.get("source", "URLhaus"),
            first_seen=datetime.utcnow(),
            last_seen=datetime.utcnow(),
            severity="alta" if item.get("status") == "online" else "media",
            raw_data_json=item.get("raw", {}),
        )
        db.add(row)
        counts["urls"] += 1

    # Build phishing dataset from malicious URLs
    phishing_urls = db.scalars(select(MaliciousURL).where(MaliciousURL.threat_type.in_(["phishing", "scam"])).limit(200))
    for item in phishing_urls:
        exists = db.scalar(select(PhishingCampaign).where(PhishingCampaign.url == item.url))
        if exists:
            continue
        db.add(
            PhishingCampaign(
                brand="Marca no determinada",
                domain=item.domain,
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
        counts["phishing"] += 1

    c2_rows = await feodo_service.fetch_c2_servers(limit=120)
    for item in c2_rows:
        host = item.get("host")
        if not host:
            continue
        exists = db.scalar(select(C2Server).where(C2Server.host == host))
        if exists:
            continue
        db.add(
            C2Server(
                host=host,
                ip=item.get("ip"),
                domain=item.get("domain"),
                port=item.get("port"),
                protocol=item.get("protocol"),
                malware_family=item.get("malware_family"),
                botnet=item.get("botnet"),
                status="activo",
                source=item.get("source", "Feodo Tracker"),
                first_seen=datetime.utcnow(),
                last_seen=datetime.utcnow(),
                country=item.get("country"),
                asn=item.get("asn"),
                severity="critica",
                raw_data_json=item.get("raw", {}),
            )
        )
        counts["c2"] += 1

    malware_rows = await malwarebazaar_service.fetch_recent_samples(limit=80)
    for item in malware_rows:
        sha = item.get("sha256")
        if not sha:
            continue
        exists = db.scalar(select(MalwareSample).where(MalwareSample.sha256 == sha))
        if exists:
            continue
        db.add(
            MalwareSample(
                sha256=sha,
                sha1=item.get("sha1"),
                md5=item.get("md5"),
                signature=item.get("signature"),
                family=item.get("family"),
                file_type=item.get("file_type"),
                tags=item.get("tags", []),
                reporter=item.get("reporter"),
                first_seen=datetime.utcnow(),
                source=item.get("source", "MalwareBazaar"),
                external_links=item.get("external_links"),
                severity="alta",
                raw_data_json=item.get("raw", {}),
            )
        )
        counts["malware"] += 1

    # Sync a small set of IPs from URLhaus hosts + canonical known abusive IPs
    candidates = {"185.220.101.8", "45.9.148.34"}
    for item in url_rows[:100]:
        host = item.get("domain") or ""
        if host.count(".") == 3 and host.replace(".", "").isdigit():
            candidates.add(host)
    for ip in list(candidates)[:12]:
        exists = db.scalar(select(MaliciousIP).where(MaliciousIP.ip == ip))
        if exists:
            continue
        abuse = await abuseipdb_service.lookup_ip(ip)
        risk = calculate_risk_score({"type": "ip", "value": ip}, {"sources": ["AbuseIPDB"], "abuse_score": abuse.get("abuse_score", 0)})
        db.add(
            MaliciousIP(
                ip=ip,
                country=abuse.get("country"),
                asn=abuse.get("asn"),
                isp=abuse.get("isp"),
                abuse_score=float(abuse.get("abuse_score", 0) or 0),
                reports_count=int(abuse.get("reports_count", 0) or 0),
                categories=abuse.get("categories", []),
                source=abuse.get("source", "AbuseIPDB"),
                severity=risk["severity"],
                raw_data_json=abuse.get("raw", {}),
            )
        )
        counts["ips"] += 1

    db.commit()
    return counts

