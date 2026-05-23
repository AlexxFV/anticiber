"use client";

import { FormEvent, useEffect, useState } from "react";

import { MetricCard } from "@/components/metric-card";
import { SeverityBadge } from "@/components/severity-badge";
import { TopHeader } from "@/components/top-header";
import { DataTable } from "@/components/ui/data-table";
import { api } from "@/lib/api";
import { ServerAttack } from "@/lib/types";
import { formatDate } from "@/lib/utils";

type Stats = {
  total_events_7d: number;
  by_severity: Record<string, number>;
};

export default function ServerAttacksPage() {
  const [rows, setRows] = useState<ServerAttack[]>([]);
  const [stats, setStats] = useState<Stats | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [path, setPath] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [working, setWorking] = useState(false);

  const load = async () => {
    const [events, s] = await Promise.all([api.serverEvents(), api.serverStats()]);
    setRows(events);
    setStats(s as Stats);
  };

  useEffect(() => {
    void load();
  }, []);

  const upload = async (event: FormEvent) => {
    event.preventDefault();
    if (!file) return;
    setWorking(true);
    setError(null);
    setMessage(null);
    try {
      const resp = await api.uploadServerLog(file);
      setMessage(resp.message);
      setFile(null);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "No se pudo analizar el archivo.");
    } finally {
      setWorking(false);
    }
  };

  const analyzePath = async () => {
    if (!path.trim()) return;
    setWorking(true);
    setError(null);
    setMessage(null);
    try {
      const resp = await api.analyzeServerLogPath(path.trim());
      setMessage(resp.message);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "No se pudo analizar la ruta.");
    } finally {
      setWorking(false);
    }
  };

  return (
    <>
      <TopHeader title="Ataques en servidor (Nginx)" subtitle="Detección defensiva de fuerza bruta, SQLi, RCE, scanners y rutas sensibles." onRefresh={load} />
      <section className="grid gap-3 md:grid-cols-3">
        <MetricCard label="Eventos 7 días" value={stats?.total_events_7d || 0} hint="Histórico defensivo de 7 días" />
        <MetricCard label="Críticos" value={stats?.by_severity?.critica || 0} />
        <MetricCard label="Altos" value={stats?.by_severity?.alta || 0} />
      </section>
      <section className="panel p-4">
        <form onSubmit={upload} className="flex flex-wrap items-center gap-3">
          <input
            type="file"
            accept=".log"
            onChange={(event) => setFile(event.target.files?.[0] || null)}
            className="min-w-[260px] flex-1 rounded-md border border-border bg-slate-950/50 px-3 py-2 text-sm"
          />
          <button disabled={!file || working} className="rounded-md border border-accent/50 bg-accent/10 px-4 py-2 text-sm text-accent disabled:opacity-50">
            {working ? "Analizando..." : "Subir access.log"}
          </button>
        </form>
        <div className="mt-3 flex flex-wrap gap-3">
          <input
            value={path}
            onChange={(event) => setPath(event.target.value)}
            placeholder="Ruta local del access.log en el servidor"
            className="min-w-[280px] flex-1 rounded-md border border-border bg-slate-950/50 px-3 py-2 text-sm"
          />
          <button onClick={analyzePath} disabled={!path.trim() || working} className="rounded-md border border-emerald-400/50 bg-emerald-500/10 px-4 py-2 text-sm text-emerald-300 disabled:opacity-50">
            Analizar ruta
          </button>
        </div>
        {message ? <p className="mt-3 text-xs text-emerald-300">{message}</p> : null}
        {error ? <p className="mt-3 text-xs text-critical">{error}</p> : null}
      </section>
      <DataTable
        title="Eventos normalizados"
        rows={rows}
        filter={(row, q) => row.source_ip.toLowerCase().includes(q) || row.attack_type.toLowerCase().includes(q) || row.path.toLowerCase().includes(q)}
        pageSize={12}
        columns={[
          { key: "time", header: "Timestamp", render: (row) => formatDate(row.timestamp) },
          { key: "ip", header: "IP atacante", render: (row) => <span className="font-mono">{row.source_ip}</span> },
          { key: "method", header: "Método", render: (row) => row.method },
          { key: "path", header: "Ruta", render: (row) => <span className="max-w-[300px] break-all text-xs">{row.path}</span> },
          { key: "type", header: "Tipo", render: (row) => row.attack_type },
          { key: "reason", header: "Motivo", render: (row) => <span className="max-w-[300px] text-xs">{row.detection_reason}</span> },
          { key: "sev", header: "Severidad", render: (row) => <SeverityBadge severity={row.severity} /> }
        ]}
      />
    </>
  );
}
