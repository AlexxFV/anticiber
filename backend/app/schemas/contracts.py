from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["baja", "media", "alta", "critica"]


class APIMessage(BaseModel):
    ok: bool = True
    message: str


class RiskResult(BaseModel):
    score: float
    severity: Severity
    reasons: list[str]
    recommended_actions: list[str]


class DashboardSummary(BaseModel):
    malicious_ips: int
    malicious_urls: int
    phishing_campaigns: int
    c2_active: int
    server_attacks: int
    ioc_analyzed: int
    malware_samples: int
    critical_alerts: int
    risk_level: str
    last_updated_at: datetime
    integrations_status: dict[str, str]
    demo_mode: bool


class TimelinePoint(BaseModel):
    date: str
    total_events: int
    critical_events: int


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    description: str
    severity: Severity
    module: str
    related_ioc: str | None
    status: str
    created_at: datetime
    resolved_at: datetime | None


class MaliciousIPOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ip: str
    country: str | None
    asn: str | None
    isp: str | None
    abuse_score: float
    reports_count: int
    categories: list[str] | None
    source: str
    last_reported_at: datetime | None
    severity: Severity
    raw_data_json: dict[str, Any] | None


class MaliciousURLOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    url: str
    domain: str | None
    status: str
    threat_type: str | None
    malware_family: str | None
    tags: list[str] | None
    source: str
    first_seen: datetime | None
    last_seen: datetime | None
    severity: Severity
    raw_data_json: dict[str, Any] | None


class PhishingCampaignOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    brand: str
    domain: str | None
    url: str | None
    status: str
    source: str
    first_seen: datetime | None
    last_seen: datetime | None
    verification_status: str
    severity: Severity
    raw_data_json: dict[str, Any] | None


class C2ServerOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    host: str
    ip: str | None
    domain: str | None
    port: int | None
    protocol: str | None
    malware_family: str | None
    botnet: str | None
    status: str
    source: str
    first_seen: datetime | None
    last_seen: datetime | None
    country: str | None
    asn: str | None
    severity: Severity
    raw_data_json: dict[str, Any] | None


class ServerAttackOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: datetime
    source_ip: str
    method: str
    path: str
    status_code: int | None
    user_agent: str | None
    attack_type: str
    detection_reason: str
    severity: Severity
    recommendation: str
    raw_log_line: str
    created_at: datetime


class IOCAnalyzeIn(BaseModel):
    value: str = Field(min_length=3, max_length=4096)


class IOCAnalysisOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ioc_type: str
    ioc_value: str
    risk_score: float
    severity: Severity
    sources_used: list[str] | None
    ai_summary: str | None
    recommendations: list[str] | None
    raw_results_json: dict[str, Any] | None
    created_at: datetime


class OSINTWatchIn(BaseModel):
    target_type: str
    target_value: str
    organization: str | None = None
    notes: str | None = None
    enabled: bool = True


class OSINTWatchOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    target_type: str
    target_value: str
    organization: str | None
    notes: str | None
    enabled: bool
    created_at: datetime
    updated_at: datetime


class OSINTFindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    watch_id: int
    finding_type: str
    title: str
    description: str
    source: str
    url: str | None
    severity: Severity
    raw_data_json: dict[str, Any] | None
    created_at: datetime


class MalwareSampleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    sha256: str
    sha1: str | None
    md5: str | None
    signature: str | None
    family: str | None
    file_type: str | None
    tags: list[str] | None
    reporter: str | None
    first_seen: datetime | None
    source: str
    external_links: dict[str, Any] | None
    severity: Severity
    raw_data_json: dict[str, Any] | None


class IntegrationConfigIn(BaseModel):
    api_key: str | None = Field(default=None, max_length=500)
    enabled: bool = True


class IntegrationStatusOut(BaseModel):
    service_name: str
    description: str
    enabled: bool
    configured: bool
    status: str
    limit_info: str
    last_test_at: datetime | None


class ThreatIndicatorOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    type: str
    value: str
    source: str
    risk_score: float
    severity: Severity
    first_seen: datetime | None
    last_seen: datetime | None
    tags: list[str] | None
    raw_data_json: dict[str, Any] | None
    created_at: datetime
    updated_at: datetime
