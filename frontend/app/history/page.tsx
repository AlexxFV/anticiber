"use client";

import { useEffect, useMemo, useState } from "react";

import { SeverityBadge } from "@/components/severity-badge";
import { TopHeader } from "@/components/top-header";
import { DataTable } from "@/components/ui/data-table";
import { api } from "@/lib/api";
import { ThreatIndicator } from "@/lib/types";
import { formatDate } from "@/lib/utils";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000/api";

export default function HistoryPage() {
  const [rows, setRows] = useState<ThreatIndicator[]>([]);
  useEffect(() => {
    void api.history().then(setRows);
  }, []);

  const exportLinks = useMemo(
    () => ({
      csv: `${API_BASE}/history/export/csv`,
      json: `${API_BASE}/history/export/json`
    }),
    []
  );

  return (
    <>
      <TopHeader title="Histórico de eventos e IOCs" subtitle="Búsqueda global, trazabilidad y exportación CSV/JSON." />
      <section className="panel flex flex-wrap items-center gap-3 p-4">
        <a href={exportLinks.csv} className="rounded-md border border-accent/50 bg-accent/10 px-4 py-2 text-sm text-accent">
          Exportar CSV
        </a>
        <a href={exportLinks.json} className="rounded-md border border-accent/50 bg-accent/10 px-4 py-2 text-sm text-accent">
          Exportar JSON
        </a>
      </section>
      <DataTable
        title="Indicadores históricos"
        rows={rows}
        filter={(row, q) => row.value.toLowerCase().includes(q) || row.type.toLowerCase().includes(q) || row.source.toLowerCase().includes(q)}
        columns={[
          { key: "type", header: "Tipo", render: (row) => row.type },
          { key: "value", header: "Valor", render: (row) => <span className="font-mono text-xs">{row.value}</span> },
          { key: "source", header: "Fuente", render: (row) => row.source },
          { key: "risk", header: "Riesgo", render: (row) => row.risk_score.toFixed(1) },
          { key: "sev", header: "Severidad", render: (row) => <SeverityBadge severity={row.severity} /> },
          { key: "date", header: "Actualizado", render: (row) => formatDate(row.updated_at) }
        ]}
      />
    </>
  );
}

