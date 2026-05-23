"use client";

import { useEffect, useState } from "react";

import { TopHeader } from "@/components/top-header";
import { api } from "@/lib/api";
import { IntegrationStatus } from "@/lib/types";
import { formatDate } from "@/lib/utils";

type LocalState = Record<string, string>;

export default function SettingsPage() {
  const [rows, setRows] = useState<IntegrationStatus[]>([]);
  const [keys, setKeys] = useState<LocalState>({});
  const [saving, setSaving] = useState<string | null>(null);

  const load = async () => setRows(await api.integrations());
  useEffect(() => {
    void load();
  }, []);

  const save = async (service: string, enabled: boolean) => {
    setSaving(service);
    try {
      await api.updateIntegration(service, keys[service] || "", enabled);
      await load();
    } finally {
      setSaving(null);
    }
  };

  const test = async (service: string) => {
    setSaving(service);
    try {
      await api.testIntegration(service);
      await load();
    } finally {
      setSaving(null);
    }
  };

  return (
    <>
      <TopHeader title="Configuración de integraciones" subtitle="Las API keys no se almacenan en frontend. Se gestionan por backend y variables de entorno." />
      <div className="space-y-3">
        {rows.map((row) => (
          <section key={row.service_name} className="panel p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h3 className="text-lg font-semibold capitalize">{row.service_name}</h3>
                <p className="text-sm text-slate-400">{row.description}</p>
                <p className="mt-1 text-xs text-slate-500">Límite aproximado: {row.limit_info}</p>
                <p className="mt-1 text-xs text-slate-500">Última prueba: {formatDate(row.last_test_at)}</p>
              </div>
              <div className="rounded-md border border-border px-2 py-1 text-xs">
                Estado: <span className={row.status === "ok" ? "text-low" : row.status === "error" ? "text-critical" : "text-slate-300"}>{row.status}</span>
              </div>
            </div>
            <div className="mt-4 grid gap-3 md:grid-cols-[1fr_auto_auto_auto]">
              <input
                type="password"
                placeholder="API key"
                value={keys[row.service_name] || ""}
                onChange={(e) => setKeys((p) => ({ ...p, [row.service_name]: e.target.value }))}
                className="rounded-md border border-border bg-slate-950/50 px-3 py-2 text-sm"
              />
              <button
                onClick={() => save(row.service_name, true)}
                disabled={saving === row.service_name}
                className="rounded-md border border-accent/50 bg-accent/10 px-3 py-2 text-sm text-accent"
              >
                Guardar
              </button>
              <button
                onClick={() => save(row.service_name, false)}
                disabled={saving === row.service_name}
                className="rounded-md border border-border px-3 py-2 text-sm"
              >
                Desactivar
              </button>
              <button
                onClick={() => test(row.service_name)}
                disabled={saving === row.service_name}
                className="rounded-md border border-emerald-500/50 bg-emerald-500/10 px-3 py-2 text-sm text-emerald-300"
              >
                Test
              </button>
            </div>
          </section>
        ))}
      </div>
    </>
  );
}

