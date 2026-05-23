export type Severity = "baja" | "media" | "alta" | "critica";

export type DashboardSummary = {
  malicious_ips: number;
  malicious_urls: number;
  phishing_campaigns: number;
  c2_active: number;
  server_attacks: number;
  ioc_analyzed: number;
  malware_samples: number;
  critical_alerts: number;
  risk_level: string;
  last_updated_at: string;
  integrations_status: Record<string, string>;
  demo_mode: boolean;
};

export type TimelinePoint = {
  date: string;
  total_events: number;
  critical_events: number;
};

export type Alert = {
  id: number;
  title: string;
  description: string;
  severity: Severity;
  module: string;
  related_ioc: string | null;
  status: string;
  created_at: string;
};

export type MaliciousIP = {
  id: number;
  ip: string;
  country: string | null;
  source: string;
  abuse_score: number;
  categories: string[] | null;
  last_reported_at: string | null;
  severity: Severity;
};

export type MaliciousURL = {
  id: number;
  url: string;
  domain: string | null;
  status: string;
  threat_type: string | null;
  source: string;
  last_seen: string | null;
  severity: Severity;
};

export type PhishingCampaign = {
  id: number;
  brand: string;
  domain: string | null;
  url: string | null;
  status: string;
  source: string;
  last_seen: string | null;
  severity: Severity;
  verification_status: string;
};

export type C2Server = {
  id: number;
  host: string;
  ip: string | null;
  port: number | null;
  protocol: string | null;
  malware_family: string | null;
  status: string;
  source: string;
  last_seen: string | null;
  severity: Severity;
};

export type ServerAttack = {
  id: number;
  timestamp: string;
  source_ip: string;
  method: string;
  path: string;
  attack_type: string;
  severity: Severity;
  detection_reason: string;
  recommendation: string;
};

export type IOCAnalysis = {
  id: number;
  ioc_type: string;
  ioc_value: string;
  risk_score: number;
  severity: Severity;
  sources_used: string[] | null;
  ai_summary: string | null;
  recommendations: string[] | null;
  created_at: string;
};

export type MalwareSample = {
  id: number;
  sha256: string;
  family: string | null;
  signature: string | null;
  file_type: string | null;
  tags: string[] | null;
  first_seen: string | null;
  severity: Severity;
};

export type IntegrationStatus = {
  service_name: string;
  description: string;
  enabled: boolean;
  configured: boolean;
  status: string;
  limit_info: string;
  last_test_at: string | null;
};

export type ThreatIndicator = {
  id: number;
  type: string;
  value: string;
  source: string;
  risk_score: number;
  severity: Severity;
  updated_at: string;
};

export type OSINTWatch = {
  id: number;
  target_type: string;
  target_value: string;
  organization: string | null;
  notes: string | null;
  enabled: boolean;
  created_at: string;
};

export type OSINTFinding = {
  id: number;
  watch_id: number;
  finding_type: string;
  title: string;
  description: string;
  source: string;
  url: string | null;
  severity: Severity;
  created_at: string;
};

