"use client";

import { RefreshCw } from "lucide-react";

type Props = {
  title: string;
  subtitle?: string;
  onRefresh?: () => void;
};

export function TopHeader({ title, subtitle, onRefresh }: Props) {
  return (
    <header className="panel-soft glow-ring fade-up flex flex-wrap items-center justify-between gap-4 p-5">
      <div>
        <p className="mb-2 inline-flex items-center rounded-full border border-emerald-400/40 bg-emerald-500/10 px-2 py-1 text-[10px] font-semibold uppercase tracking-[0.16em] text-emerald-300">
          Plataforma activa
        </p>
        <h2 className="title-gradient text-2xl font-semibold">{title}</h2>
        {subtitle ? <p className="mt-1 text-sm text-slate-400">{subtitle}</p> : null}
      </div>
      {onRefresh ? (
        <button
          onClick={onRefresh}
          className="inline-flex items-center gap-2 rounded-md border border-accent/50 bg-accent/15 px-4 py-2 text-sm text-accent transition hover:bg-accent/25"
        >
          <RefreshCw size={14} />
          Refrescar datos
        </button>
      ) : null}
    </header>
  );
}
