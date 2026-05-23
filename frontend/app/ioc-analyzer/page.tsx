"use client";

import { FormEvent, useEffect, useState } from "react";

import { SeverityBadge } from "@/components/severity-badge";
import { TopHeader } from "@/components/top-header";
import { DataTable } from "@/components/ui/data-table";
import { api } from "@/lib/api";
import { IOCAnalysis } from "@/lib/types";
import { formatDate } from "@/lib/utils";

export default function IocAnalyzerPage() {
  const [history, setHistory] = useState<IOCAnalysis[]>([]);
  const [value, setValue] = useState("");
  const [latest, setLatest] = useState<IOCAnalysis | null>(null);
  const [loading, setLoading] = useState(false);

  const load = async () => setHistory(await api.iocHistory());
  useEffect(() => {
    void load();
  }, []);

  const onAnalyze = async (e: FormEvent) => {
    e.preventDefault();
    if (!value.trim()) return;
    setLoading(true);
    try {
      const result = await api.analyzeIOC(value.trim());
      setLatest(result);
      setValue("");
      await load();
    } finally {
      setLoading(false);
    }
  };

  return (
    <>
      <TopHeader title="Analizador IA de IOCs" subtitle="Entrada libre: IP, URL, dominio, hash, email, user-agent o línea de log." />
      <section className="panel p-4">
        <form onSubmit={onAnalyze} className="flex flex-wrap gap-3">
          <input
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder="Pega un IOC para análisis defensivo"
            className="min-w-[280px] flex-1 rounded-md border border-border bg-slate-950/50 px-3 py-2 text-sm"
          />
          <button disabled={loading} className="rounded-md border border-accent/50 bg-accent/10 px-4 py-2 text-sm text-accent disabled:opacity-50">
            {loading ? "Analizando..." : "Analizar IOC"}
          </button>
        </form>
      </section>

      {latest ? (
        <section className="panel p-4">
          <h3 className="text-lg font-semibold">Resultado más reciente</h3>
          <p className="mt-2 text-sm">
            IOC: <span className="font-mono">{latest.ioc_value}</span> · Tipo: {latest.ioc_type} · Riesgo: {latest.risk_score}
          </p>
          <div className="mt-3">
            <SeverityBadge severity={latest.severity} />
          </div>
          <pre className="mt-4 max-h-64 overflow-auto rounded-md border border-border bg-slate-950/50 p-3 text-xs whitespace-pre-wrap">
            {latest.ai_summary}
          </pre>
        </section>
      ) : null}

      <DataTable
        title="Histórico de análisis IOC"
        rows={history}
        filter={(row, q) => row.ioc_value.toLowerCase().includes(q) || row.ioc_type.toLowerCase().includes(q)}
        columns={[
          { key: "ioc", header: "IOC", render: (row) => <span className="font-mono text-xs">{row.ioc_value}</span> },
          { key: "type", header: "Tipo", render: (row) => row.ioc_type },
          { key: "score", header: "Score", render: (row) => row.risk_score.toFixed(1) },
          { key: "sev", header: "Severidad", render: (row) => <SeverityBadge severity={row.severity} /> },
          { key: "sources", header: "Fuentes", render: (row) => (row.sources_used || []).join(", ") || "-" },
          { key: "date", header: "Fecha", render: (row) => formatDate(row.created_at) }
        ]}
      />
    </>
  );
}

