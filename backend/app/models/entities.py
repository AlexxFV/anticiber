from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def now_utc() -> datetime:
    return datetime.utcnow()


class UserConfig(Base):
    __tablename__ = "user_configs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    service_name: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    api_key_encrypted: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(32), default="desconocido")
    last_test_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=now_utc)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=now_utc, onupdate=now_utc)


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    type: Mapped[str] = mapped_column(String(32), index=True)
    value: Mapped[str] = mapped_column(String(512), index=True)
    source: Mapped[str] = mapped_column(String(64), default="demo")
    risk_score: Mapped[float] = mapped_column(Float, default=0)
    severity: Mapped[str] = mapped_column(String(16), default="baja", index=True)
    first_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    tags: Mapped[Optional[list[str]]] = mapped_column(JSON, nullable=True)
    raw_data_json: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=now_utc)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=now_utc, onupdate=now_utc)


class MaliciousIP(Base):
    __tablename__ = "malicious_ips"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    ip: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    country: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    asn: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    isp: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    abuse_score: Mapped[float] = mapped_column(Float, default=0)
    reports_count: Mapped[int] = mapped_column(Integer, default=0)
    categories: Mapped[Optional[list[str]]] = mapped_column(JSON, nullable=True)
    source: Mapped[str] = mapped_column(String(64), default="demo")
    last_reported_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    severity: Mapped[str] = mapped_column(String(16), default="media")
    raw_data_json: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)


class MaliciousURL(Base):
    __tablename__ = "malicious_urls"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    url: Mapped[str] = mapped_column(Text, unique=True)
    domain: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(32), default="desconocido")
    threat_type: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    malware_family: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    tags: Mapped[Optional[list[str]]] = mapped_column(JSON, nullable=True)
    source: Mapped[str] = mapped_column(String(64), default="demo")
    first_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    severity: Mapped[str] = mapped_column(String(16), default="media")
    raw_data_json: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)


class PhishingCampaign(Base):
    __tablename__ = "phishing_campaigns"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    brand: Mapped[str] = mapped_column(String(128), index=True)
    domain: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    url: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="activa")
    source: Mapped[str] = mapped_column(String(64), default="demo")
    first_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    verification_status: Mapped[str] = mapped_column(String(32), default="pendiente")
    severity: Mapped[str] = mapped_column(String(16), default="alta")
    raw_data_json: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)


class C2Server(Base):
    __tablename__ = "c2_servers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    host: Mapped[str] = mapped_column(String(255), index=True)
    ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    domain: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    protocol: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    malware_family: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    botnet: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="activo")
    source: Mapped[str] = mapped_column(String(64), default="demo")
    first_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    country: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    asn: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    severity: Mapped[str] = mapped_column(String(16), default="critica")
    raw_data_json: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)


class ServerAttack(Base):
    __tablename__ = "server_attacks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, index=True)
    source_ip: Mapped[str] = mapped_column(String(64), index=True)
    method: Mapped[str] = mapped_column(String(16))
    path: Mapped[str] = mapped_column(Text)
    status_code: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    attack_type: Mapped[str] = mapped_column(String(64), index=True)
    detection_reason: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    recommendation: Mapped[str] = mapped_column(Text)
    raw_log_line: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=now_utc)


class IOCAnalysis(Base):
    __tablename__ = "ioc_analyses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    ioc_type: Mapped[str] = mapped_column(String(32), index=True)
    ioc_value: Mapped[str] = mapped_column(String(512), index=True)
    risk_score: Mapped[float] = mapped_column(Float, default=0)
    severity: Mapped[str] = mapped_column(String(16), default="baja")
    sources_used: Mapped[Optional[list[str]]] = mapped_column(JSON, nullable=True)
    ai_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    recommendations: Mapped[Optional[list[str]]] = mapped_column(JSON, nullable=True)
    raw_results_json: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=now_utc)


class OSINTWatch(Base):
    __tablename__ = "osint_watches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    target_type: Mapped[str] = mapped_column(String(32), index=True)
    target_value: Mapped[str] = mapped_column(String(255), index=True)
    organization: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=now_utc)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=now_utc, onupdate=now_utc)

    findings: Mapped[list[OSINTFinding]] = relationship(back_populates="watch")


class OSINTFinding(Base):
    __tablename__ = "osint_findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    watch_id: Mapped[int] = mapped_column(ForeignKey("osint_watches.id"))
    finding_type: Mapped[str] = mapped_column(String(64), index=True)
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text)
    source: Mapped[str] = mapped_column(String(64))
    url: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(16), default="media")
    raw_data_json: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=now_utc)

    watch: Mapped[OSINTWatch] = relationship(back_populates="findings")


class MalwareSample(Base):
    __tablename__ = "malware_samples"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    sha256: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    sha1: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    md5: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    signature: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    family: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    file_type: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    tags: Mapped[Optional[list[str]]] = mapped_column(JSON, nullable=True)
    reporter: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    first_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    source: Mapped[str] = mapped_column(String(64), default="malwarebazaar")
    external_links: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    severity: Mapped[str] = mapped_column(String(16), default="alta")
    raw_data_json: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    module: Mapped[str] = mapped_column(String(64), index=True)
    related_ioc: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="abierta", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=now_utc)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)



