"use client";

import { FormEvent, useEffect, useState } from "react";

import { SeverityBadge } from "@/components/severity-badge";
import { TopHeader } from "@/components/top-header";
import { DataTable } from "@/components/ui/data-table";
import { api } from "@/lib/api";
import { PhishingCampaign } from "@/lib/types";
import { formatDate } from "@/lib/utils";

export default function PhishingPage() {
  const [rows, setRows] = useState<PhishingCampaign[]>([]);
  const [syncing, setSyncing] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [url, setUrl] = useState("login-microsoft-secure.example.com/verify-account");
  const [brand, setBrand] = useState("Microsoft");
  const [lastResult, setLastResult] = useState<PhishingCampaign | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = async () => setRows(await api.phishing());

  useEffect(() => {
    void load();
  }, []);

  const analyze = async (event: FormEvent) => {
    event.preventDefault();
    if (!url.trim()) return;
    setAnalyzing(true);
    setMessage(null);
    setError(null);
    setLastResult(null);
    try {
      const result = await api.analyzePhishingUrl(url.trim(), brand.trim() || undefined);
      setLastResult(result);
      setMessage("URL analizada y campaña creada/actualizada.");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "No se pudo analizar la URL de phishing.");
    } finally {
      setAnalyzing(false);
    }
  };

  return (
    <>
      <TopHeader
        title="Phishing accionable"
        subtitle="Pega una URL sospechosa, calcula riesgo y crea una campaña visible para demo o investigación."
        onRefresh={load}
      />

      <section className="panel-soft grid gap-4 p-4 xl:grid-cols-[1.3fr_0.7fr]">
        <form onSubmit={analyze} className="space-y-3">
          <div>
            <label className="text-xs uppercase tracking-wide text-slate-400">URL sospechosa</label>
            <input
              value={url}
              onChange={(event) => setUrl(event.target.value)}
              className="mt-1 w-full rounded-md border border-border bg-slate-950/50 px-3 py-2 text-sm"
              placeholder="login-microsoft-secure.example.com/verify-account"
            />
          </div>
          <div>
            <label className="text-xs uppercase tracking-wide text-slate-400">Marca suplantada opcional</label>
            <input
              value={brand}
              onChange={(event) => setBrand(event.target.value)}
              className="mt-1 w-full rounded-md border border-border bg-slate-950/50 px-3 py-2 text-sm"
              placeholder="Microsoft, PayPal, Banco..."
            />
          </div>
          <div className="flex flex-wrap gap-2">
            <button disabled={analyzing} className="rounded-md border border-accent/50 bg-accent/10 px-4 py-2 text-sm text-accent disabled:opacity-50">
              {analyzing ? "Analizando..." : "Analizar URL phishing"}
            </button>
            <button
              type="button"
              onClick={() => {
                setUrl("login-paypal-security.example.net/session/verify");
                setBrand("PayPal");
              }}
              className="rounded-md border border-border px-4 py-2 text-sm text-slate-300"
            >
              Cargar ejemplo
            </button>
          </div>
        </form>
        <aside className="rounded-lg border border-border bg-slate-950/40 p-4 text-sm text-slate-300">
          <p className="font-semibold text-slate-100">Para grabar vídeo</p>
          <p className="mt-2 text-xs">Pulsa “Cargar ejemplo” y luego “Analizar URL phishing”. Verás una campaña creada con marca, dominio, severidad y fecha.</p>
          {lastResult ? (
            <div className="mt-4 space-y-2 rounded-md border border-border bg-slate-950/50 p-3">
              <p>Campaña: {lastResult.brand}</p>
              <p className="break-all font-mono text-xs">{lastResult.url}</p>
              <SeverityBadge severity={lastResult.severity} />
            </div>
          ) : null}
        </aside>
      </section>

      <section className="panel p-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-xs text-slate-400">Opcional: genera campañas desde URLs ya clasificadas como phishing en la base de datos.</p>
          <button
            onClick={async () => {
              setSyncing(true);
              setMessage(null);
              setError(null);
              try {
                const resp = await api.syncPhishing();
                setMessage(resp.message);
                await load();
              } catch (err) {
                setError(err instanceof Error ? err.message : "No se pudo sincronizar phishing.");
              } finally {
                setSyncing(false);
              }
            }}
            disabled={syncing}
            className="rounded-md border border-emerald-400/50 bg-emerald-500/10 px-4 py-2 text-sm text-emerald-300 disabled:opacity-50"
          >
            {syncing ? "Sincronizando..." : "Sincronizar desde URLs"}
          </button>
        </div>
        {message ? <p className="mt-3 text-xs text-emerald-300">{message}</p> : null}
        {error ? <p className="mt-3 text-xs text-critical">{error}</p> : null}
      </section>
      <DataTable
        title="Campañas activas"
        rows={rows}
        filter={(row, q) => row.brand.toLowerCase().includes(q) || (row.domain || "").toLowerCase().includes(q)}
        columns={[
          { key: "brand", header: "Marca", render: (row) => row.brand },
          { key: "domain", header: "Dominio", render: (row) => row.domain || "-" },
          { key: "url", header: "URL", render: (row) => <span className="max-w-[280px] break-all text-xs">{row.url || "-"}</span> },
          { key: "status", header: "Estado", render: (row) => row.status },
          { key: "verification", header: "Verificación", render: (row) => row.verification_status },
          { key: "seen", header: "Última detección", render: (row) => formatDate(row.last_seen) },
          { key: "sev", header: "Riesgo", render: (row) => <SeverityBadge severity={row.severity} /> }
        ]}
      />
    </>
  );
}
