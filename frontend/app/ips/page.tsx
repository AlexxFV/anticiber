"use client";

import { FormEvent, useEffect, useState } from "react";

import { SeverityBadge } from "@/components/severity-badge";
import { TopHeader } from "@/components/top-header";
import { DataTable } from "@/components/ui/data-table";
import { api } from "@/lib/api";
import { MaliciousIP } from "@/lib/types";
import { formatDate } from "@/lib/utils";

export default function IpsPage() {
  const [rows, setRows] = useState<MaliciousIP[]>([]);
  const [ip, setIp] = useState("");
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setRows(await api.ips());
    setLoading(false);
  };

  useEffect(() => {
    void load();
  }, []);

  const onAnalyze = async (e: FormEvent) => {
    e.preventDefault();
    if (!ip.trim()) return;
    setActionLoading(true);
    setMessage(null);
    setError(null);
    try {
      const result = await api.ipAnalyze(ip.trim());
      setMessage(`IP ${result.ip} analizada · severidad ${result.severity}`);
      setIp("");
      await load();
    } catch {
      setError("No se pudo analizar la IP.");
    } finally {
      setActionLoading(false);
    }
  };

  return (
    <>
      <TopHeader title="IPs maliciosas" subtitle="Integración con AbuseIPDB, OTX, ThreatFox y scoring defensivo." onRefresh={load} />
      <section className="panel p-4">
        <form onSubmit={onAnalyze} className="flex flex-wrap items-center gap-3">
          <input
            value={ip}
            onChange={(e) => setIp(e.target.value)}
            placeholder="Analizar IP (ej: 8.8.8.8)"
            className="min-w-[280px] flex-1 rounded-md border border-border bg-slate-950/50 px-3 py-2 text-sm outline-none focus:border-accent"
          />
          <button disabled={actionLoading} className="rounded-md border border-accent/50 bg-accent/10 px-4 py-2 text-sm text-accent disabled:opacity-50">
            {actionLoading ? "Analizando..." : "Analizar con IA"}
          </button>
        </form>
        {message ? <p className="mt-3 text-xs text-emerald-300">{message}</p> : null}
        {error ? <p className="mt-3 text-xs text-critical">{error}</p> : null}
      </section>
      {loading ? <p className="panel p-4 text-sm text-slate-400">Cargando IPs...</p> : null}
      <DataTable
        title="Base de IPs maliciosas"
        rows={rows}
        filter={(row, q) => row.ip.toLowerCase().includes(q) || (row.country || "").toLowerCase().includes(q)}
        columns={[
          { key: "ip", header: "IP", render: (row) => <span className="font-mono">{row.ip}</span> },
          { key: "country", header: "País", render: (row) => row.country || "-" },
          { key: "source", header: "Fuente", render: (row) => row.source },
          { key: "score", header: "Score", render: (row) => row.abuse_score.toFixed(0) },
          { key: "cat", header: "Categoría", render: (row) => (row.categories || []).join(", ") || "-" },
          { key: "seen", header: "Última detección", render: (row) => formatDate(row.last_reported_at) },
          { key: "sev", header: "Estado", render: (row) => <SeverityBadge severity={row.severity} /> }
        ]}
      />
    </>
  );
}
