"use client";

import { FormEvent, useEffect, useState } from "react";

import { SeverityBadge } from "@/components/severity-badge";
import { TopHeader } from "@/components/top-header";
import { DataTable } from "@/components/ui/data-table";
import { api } from "@/lib/api";
import { MaliciousURL } from "@/lib/types";
import { formatDate } from "@/lib/utils";

export default function UrlsPage() {
  const [rows, setRows] = useState<MaliciousURL[]>([]);
  const [url, setUrl] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [syncLoading, setSyncLoading] = useState(false);

  const load = async () => setRows(await api.urls());

  useEffect(() => {
    void load();
  }, []);

  const analyze = async (e: FormEvent) => {
    e.preventDefault();
    if (!url.trim()) return;
    setLoading(true);
    setError(null);
    setMessage(null);
    try {
      const result = await api.urlAnalyze(url.trim());
      setMessage(`URL analizada: ${result.url} · Riesgo ${result.severity}`);
      setUrl("");
      await load();
    } catch {
      setError("No se pudo analizar la URL. Revisa conectividad e integraciones.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <>
      <TopHeader title="URLs maliciosas" subtitle="Feed continuo URLhaus + ThreatFox. Claim visual: 75.000+ URLs monitorizadas." onRefresh={load} />
      <section className="panel p-3">
        <button
          onClick={async () => {
            setSyncLoading(true);
            setError(null);
            try {
              const resp = await api.syncUrls();
              setMessage("Sync de URLs completada.");
              if (resp.message) setMessage(resp.message);
              await load();
            } catch (err) {
              setError(err instanceof Error ? err.message : "No se pudo sincronizar URLs.");
            } finally {
              setSyncLoading(false);
            }
          }}
          disabled={syncLoading}
          className="rounded-md border border-emerald-400/50 bg-emerald-500/10 px-4 py-2 text-sm text-emerald-300 disabled:opacity-50"
        >
          {syncLoading ? "Sincronizando..." : "Sincronizar feed de URLs"}
        </button>
      </section>
      <section className="panel p-4">
        <form onSubmit={analyze} className="flex flex-wrap gap-3">
          <input
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="Analizar URL sospechosa"
            className="min-w-[280px] flex-1 rounded-md border border-border bg-slate-950/50 px-3 py-2 text-sm"
          />
          <button disabled={loading} className="rounded-md border border-accent/50 bg-accent/10 px-4 py-2 text-sm text-accent disabled:opacity-50">
            {loading ? "Analizando..." : "Enriquecer IOC"}
          </button>
        </form>
        {message ? <p className="mt-3 text-xs text-emerald-300">{message}</p> : null}
        {error ? <p className="mt-3 text-xs text-critical">{error}</p> : null}
      </section>
      <DataTable
        title="URLs maliciosas recientes"
        rows={rows}
        filter={(row, q) => row.url.toLowerCase().includes(q) || (row.domain || "").toLowerCase().includes(q)}
        columns={[
          { key: "url", header: "URL", render: (row) => <span className="max-w-[360px] break-all font-mono text-xs">{row.url}</span> },
          { key: "domain", header: "Dominio", render: (row) => row.domain || "-" },
          { key: "status", header: "Estado", render: (row) => row.status },
          { key: "type", header: "Tipo", render: (row) => row.threat_type || "-" },
          { key: "source", header: "Fuente", render: (row) => row.source },
          { key: "seen", header: "Última detección", render: (row) => formatDate(row.last_seen) },
          { key: "sev", header: "Riesgo", render: (row) => <SeverityBadge severity={row.severity} /> }
        ]}
      />
    </>
  );
}
