import {
  Alert,
  C2Server,
  DashboardSummary,
  IOCAnalysis,
  IntegrationStatus,
  MalwareSample,
  MaliciousIP,
  MaliciousURL,
  OSINTFinding,
  OSINTWatch,
  PhishingCampaign,
  ServerAttack,
  ThreatIndicator,
  TimelinePoint
} from "./types";

const CONFIGURED_API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000/api";

function getApiCandidates(): string[] {
  const candidates = [CONFIGURED_API_BASE, "http://127.0.0.1:8000/api", "http://localhost:8000/api"];
  if (typeof window !== "undefined") {
    const port = Number(window.location.port);
    if (Number.isFinite(port) && port >= 3000) {
      candidates.push(`http://127.0.0.1:${port + 5000}/api`);
      candidates.push(`http://localhost:${port + 5000}/api`);
    }
  }
  return Array.from(new Set(candidates));
}

async function fetcher<T>(path: string, init?: RequestInit): Promise<T> {
  let lastError: Error | null = null;
  for (const base of getApiCandidates()) {
    try {
      const response = await fetch(`${base}${path}`, {
        ...init,
        headers: {
          "Content-Type": "application/json",
          ...(init?.headers || {})
        },
        cache: "no-store"
      });
      if (!response.ok) {
        throw await buildApiError(response);
      }
      return response.json();
    } catch (error) {
      lastError = error instanceof Error ? error : new Error("No se pudo conectar con la API.");
      if (!(lastError instanceof TypeError)) {
        throw lastError;
      }
    }
  }
  throw new Error(`${lastError?.message || "No se pudo conectar con la API."} Verifica que el backend FastAPI esté iniciado.`);
}

async function uploadFetcher<T>(path: string, formData: FormData): Promise<T> {
  let lastError: Error | null = null;
  for (const base of getApiCandidates()) {
    try {
      const response = await fetch(`${base}${path}`, {
        method: "POST",
        body: formData,
        cache: "no-store"
      });
      if (!response.ok) {
        throw await buildApiError(response);
      }
      return response.json();
    } catch (error) {
      lastError = error instanceof Error ? error : new Error("No se pudo conectar con la API.");
      if (!(lastError instanceof TypeError)) {
        throw lastError;
      }
    }
  }
  throw new Error(`${lastError?.message || "No se pudo conectar con la API."} Verifica que el backend FastAPI esté iniciado.`);
}

async function buildApiError(response: Response): Promise<Error> {
  let detail = `Error API ${response.status}`;
  try {
    const payload = await response.json();
    detail = payload.detail || payload.message || detail;
  } catch {
    // Keep generic message.
  }
  return new Error(detail);
}

export const api = {
  health: () => fetcher<{ status: string; app: string; demo_mode: boolean }>("/health"),
  summary: () => fetcher<DashboardSummary>("/dashboard/summary"),
  refreshFeeds: () => fetcher<{ ok: boolean; message: string; counts: Record<string, number> }>("/dashboard/refresh", { method: "POST" }),
  timeline: () => fetcher<TimelinePoint[]>("/dashboard/timeline"),
  dashboardAlerts: () => fetcher<Alert[]>("/dashboard/alerts"),
  syncUrls: () => fetcher<{ ok: boolean; message: string }>("/urls/sync", { method: "POST" }),
  syncPhishing: () => fetcher<{ ok: boolean; message: string }>("/phishing/sync", { method: "POST" }),
  syncC2: () => fetcher<{ ok: boolean; message: string }>("/c2/sync", { method: "POST" }),
  syncMalware: () => fetcher<{ ok: boolean; message: string }>("/malware/sync", { method: "POST" }),
  ips: () => fetcher<MaliciousIP[]>("/ips"),
  ipAnalyze: (ip: string) => fetcher<MaliciousIP>("/ips/analyze", { method: "POST", body: JSON.stringify({ ip }) }),
  urls: () => fetcher<MaliciousURL[]>("/urls"),
  urlAnalyze: (url: string) => fetcher<MaliciousURL>("/urls/analyze", { method: "POST", body: JSON.stringify({ url }) }),
  phishing: () => fetcher<PhishingCampaign[]>("/phishing"),
  analyzePhishingUrl: (url: string, suspected_brand?: string) =>
    fetcher<PhishingCampaign>("/phishing/analyze-url", { method: "POST", body: JSON.stringify({ url, suspected_brand }) }),
  c2: () => fetcher<C2Server[]>("/c2"),
  analyzeC2Host: (host: string) => fetcher<C2Server>("/c2/analyze-host", { method: "POST", body: JSON.stringify({ host }) }),
  serverEvents: () => fetcher<ServerAttack[]>("/server-logs/events"),
  serverStats: () => fetcher<Record<string, unknown>>("/server-logs/stats"),
  uploadServerLog: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return uploadFetcher<{ ok: boolean; message: string }>("/server-logs/upload", form);
  },
  analyzeServerLogPath: (path: string) =>
    fetcher<{ ok: boolean; message: string }>("/server-logs/analyze", { method: "POST", body: JSON.stringify({ path }) }),
  iocHistory: () => fetcher<IOCAnalysis[]>("/ioc/history"),
  analyzeIOC: (value: string) => fetcher<IOCAnalysis>("/ioc/analyze", { method: "POST", body: JSON.stringify({ value }) }),
  osintWatches: () => fetcher<OSINTWatch[]>("/osint/watches"),
  osintFindings: () => fetcher<OSINTFinding[]>("/osint/findings"),
  createWatch: (payload: Partial<OSINTWatch>) => fetcher<OSINTWatch>("/osint/watches", { method: "POST", body: JSON.stringify(payload) }),
  analyzeOSINT: (watchId?: number) => fetcher<{ ok: boolean; message: string }>(`/osint/analyze${watchId ? `?watch_id=${watchId}` : ""}`, { method: "POST" }),
  malware: () => fetcher<MalwareSample[]>("/malware"),
  analyzeMalwareHash: (hash_value: string) => fetcher<Record<string, unknown>>("/malware/analyze-hash", { method: "POST", body: JSON.stringify({ hash_value }) }),
  integrations: () => fetcher<IntegrationStatus[]>("/config/integrations"),
  updateIntegration: (service: string, api_key: string, enabled: boolean) =>
    fetcher(`/config/${service}`, { method: "PUT", body: JSON.stringify({ api_key, enabled }) }),
  testIntegration: (service: string) => fetcher(`/config/test/${service}`, { method: "POST" }),
  alerts: () => fetcher<Alert[]>("/alerts"),
  resolveAlert: (id: number) => fetcher<Alert>(`/alerts/${id}/resolve`, { method: "PATCH" }),
  history: () => fetcher<ThreatIndicator[]>("/history")
};
