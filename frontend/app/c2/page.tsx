"use client";

import { FormEvent, useEffect, useState } from "react";

import { SeverityBadge } from "@/components/severity-badge";
import { TopHeader } from "@/components/top-header";
import { DataTable } from "@/components/ui/data-table";
import { api } from "@/lib/api";
import { C2Server } from "@/lib/types";
import { formatDate } from "@/lib/utils";

export default function C2Page() {
  const [rows, setRows] = useState<C2Server[]>([]);
  const [syncing, setSyncing] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [host, setHost] = useState("xworm-c2-gate.example.net");
  const [lastResult, setLastResult] = useState<C2Server | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = async () => setRows(await api.c2());

  useEffect(() => {
    void load();
  }, []);

  const analyze = async (event: FormEvent) => {
    event.preventDefault();
    if (!host.trim()) return;
    setAnalyzing(true);
    setMessage(null);
    setError(null);
    setLastResult(null);
    try {
      const result = await api.analyzeC2Host(host.trim());
      setLastResult(result);
      setMessage("Host C2 analizado y guardado.");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "No se pudo analizar el host C2.");
    } finally {
      setAnalyzing(false);
    }
  };

  return (
    <>
      <TopHeader title="Botnets / C2 accionable" subtitle="Analiza un host/IP sospechoso y guarda una evidencia C2 visible." onRefresh={load} />

      <section className="panel-soft grid gap-4 p-4 xl:grid-cols-[1.3fr_0.7fr]">
        <form onSubmit={analyze} className="space-y-3">
          <div>
            <label className="text-xs uppercase tracking-wide text-slate-400">Host, dominio o IP sospechosa</label>
            <input
              value={host}
              onChange={(event) => setHost(event.target.value)}
              className="mt-1 w-full rounded-md border border-border bg-slate-950/50 px-3 py-2 text-sm"
              placeholder="xworm-c2-gate.example.net"
            />
          </div>
          <div className="flex flex-wrap gap-2">
            <button disabled={analyzing} className="rounded-md border border-accent/50 bg-accent/10 px-4 py-2 text-sm text-accent disabled:opacity-50">
              {analyzing ? "Analizando..." : "Analizar host C2"}
            </button>
            <button
              type="button"
              onClick={() => setHost("qakbot-command-panel.example.org")}
              className="rounded-md border border-border px-4 py-2 text-sm text-slate-300"
            >
              Cargar ejemplo
            </button>
          </div>
        </form>
        <aside className="rounded-lg border border-border bg-slate-950/40 p-4 text-sm text-slate-300">
          <p className="font-semibold text-slate-100">Para grabar vídeo</p>
          <p className="mt-2 text-xs">Pulsa “Cargar ejemplo” y luego “Analizar host C2”. Verás host, puerto, familia, fuente y criticidad en la tabla.</p>
          {lastResult ? (
            <div className="mt-4 space-y-2 rounded-md border border-border bg-slate-950/50 p-3">
              <p className="break-all font-mono text-xs">{lastResult.host}</p>
              <p>Familia: {lastResult.malware_family || "sin confirmar"}</p>
              <SeverityBadge severity={lastResult.severity} />
            </div>
          ) : null}
        </aside>
      </section>

      <section className="panel p-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-xs text-slate-400">Opcional: intenta traer C2 desde Feodo/ThreatFox. Puede no añadir nada si no hay datos nuevos.</p>
          <button
            onClick={async () => {
              setSyncing(true);
              setMessage(null);
              setError(null);
              try {
                const resp = await api.syncC2();
                setMessage(resp.message);
                await load();
              } catch (err) {
                setError(err instanceof Error ? err.message : "No se pudo sincronizar C2.");
              } finally {
                setSyncing(false);
              }
            }}
            disabled={syncing}
            className="rounded-md border border-emerald-400/50 bg-emerald-500/10 px-4 py-2 text-sm text-emerald-300 disabled:opacity-50"
          >
            {syncing ? "Sincronizando..." : "Sincronizar feeds C2"}
          </button>
        </div>
        {message ? <p className="mt-3 text-xs text-emerald-300">{message}</p> : null}
        {error ? <p className="mt-3 text-xs text-critical">{error}</p> : null}
      </section>
      <DataTable
        title="Infraestructura C2 activa"
        rows={rows}
        filter={(row, q) => row.host.toLowerCase().includes(q) || (row.malware_family || "").toLowerCase().includes(q)}
        columns={[
          { key: "host", header: "Host", render: (row) => <span className="font-mono">{row.host}</span> },
          { key: "port", header: "Puerto", render: (row) => row.port || "-" },
          { key: "protocol", header: "Protocolo", render: (row) => row.protocol || "-" },
          { key: "family", header: "Familia", render: (row) => row.malware_family || "-" },
          { key: "source", header: "Fuente", render: (row) => row.source },
          { key: "seen", header: "Última detección", render: (row) => formatDate(row.last_seen) },
          { key: "sev", header: "Criticidad", render: (row) => <SeverityBadge severity={row.severity} /> }
        ]}
      />
    </>
  );
}
