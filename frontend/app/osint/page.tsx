"use client";

import { FormEvent, useEffect, useState } from "react";

import { SeverityBadge } from "@/components/severity-badge";
import { TopHeader } from "@/components/top-header";
import { DataTable } from "@/components/ui/data-table";
import { api } from "@/lib/api";
import { OSINTFinding, OSINTWatch } from "@/lib/types";
import { formatDate } from "@/lib/utils";

export default function OsintPage() {
  const [watches, setWatches] = useState<OSINTWatch[]>([]);
  const [findings, setFindings] = useState<OSINTFinding[]>([]);
  const [target, setTarget] = useState("");
  const [organization, setOrganization] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);

  const load = async () => {
    const [w, f] = await Promise.all([api.osintWatches(), api.osintFindings()]);
    setWatches(w);
    setFindings(f);
  };
  useEffect(() => {
    void load();
  }, []);

  const createWatch = async (e: FormEvent) => {
    e.preventDefault();
    if (!target.trim()) return;
    setCreating(true);
    setMessage(null);
    setError(null);
    try {
      await api.createWatch({
        target_type: "dominio",
        target_value: target.trim(),
        organization: organization.trim() || null,
        notes: "Alta manual desde UI",
        enabled: true
      });
      setMessage("Objetivo OSINT creado.");
      setTarget("");
      setOrganization("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "No se pudo crear el objetivo.");
    } finally {
      setCreating(false);
    }
  };

  const analyzeAll = async () => {
    setAnalyzing(true);
    setMessage(null);
    setError(null);
    try {
      const resp = await api.analyzeOSINT();
      setMessage(resp.message);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "No se pudo ejecutar OSINT.");
    } finally {
      setAnalyzing(false);
    }
  };

  return (
    <>
      <TopHeader title="Vigilancia OSINT defensiva" subtitle="Monitorización pasiva de dominios, organizaciones y exposición pública autorizada." />
      <section className="panel border-amber-400/30 bg-amber-500/10 p-4 text-sm text-amber-100">
        Usar únicamente sobre activos propios o con autorización.
      </section>
      <section className="panel p-4">
        <form onSubmit={createWatch} className="grid gap-3 md:grid-cols-3">
          <input
            value={organization}
            onChange={(e) => setOrganization(e.target.value)}
            placeholder="Organización"
            className="rounded-md border border-border bg-slate-950/50 px-3 py-2 text-sm"
          />
          <input
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="Dominio o email autorizado"
            className="rounded-md border border-border bg-slate-950/50 px-3 py-2 text-sm"
          />
          <button disabled={creating} className="rounded-md border border-accent/50 bg-accent/10 px-4 py-2 text-sm text-accent disabled:opacity-50">
            {creating ? "Creando..." : "Crear vigilancia"}
          </button>
        </form>
        <div className="mt-3 flex flex-wrap items-center gap-3">
          <button
            onClick={analyzeAll}
            disabled={analyzing}
            className="rounded-md border border-emerald-400/50 bg-emerald-500/10 px-4 py-2 text-sm text-emerald-300 disabled:opacity-50"
          >
            {analyzing ? "Analizando OSINT..." : "Analizar objetivos activos"}
          </button>
          {message ? <span className="text-xs text-emerald-300">{message}</span> : null}
          {error ? <span className="text-xs text-critical">{error}</span> : null}
        </div>
      </section>

      <DataTable
        title="Objetivos monitorizados"
        rows={watches}
        filter={(row, q) => row.target_value.toLowerCase().includes(q) || (row.organization || "").toLowerCase().includes(q)}
        columns={[
          { key: "org", header: "Organización", render: (row) => row.organization || "-" },
          { key: "type", header: "Tipo", render: (row) => row.target_type },
          { key: "target", header: "Objetivo", render: (row) => row.target_value },
          { key: "enabled", header: "Activo", render: (row) => (row.enabled ? "Sí" : "No") },
          { key: "created", header: "Creado", render: (row) => formatDate(row.created_at) }
        ]}
      />

      <DataTable
        title="Hallazgos OSINT"
        rows={findings}
        filter={(row, q) => row.title.toLowerCase().includes(q) || row.description.toLowerCase().includes(q)}
        columns={[
          { key: "title", header: "Hallazgo", render: (row) => row.title },
          { key: "source", header: "Fuente", render: (row) => row.source },
          { key: "desc", header: "Descripción", render: (row) => <span className="max-w-[360px] text-xs">{row.description}</span> },
          { key: "sev", header: "Severidad", render: (row) => <SeverityBadge severity={row.severity} /> },
          { key: "date", header: "Fecha", render: (row) => formatDate(row.created_at) }
        ]}
      />
    </>
  );
}
