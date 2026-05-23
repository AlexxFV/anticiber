"use client";

import { ReactNode, useMemo, useState } from "react";

type Column<T> = {
  key: string;
  header: string;
  render: (row: T) => ReactNode;
  sortValue?: (row: T) => string | number;
};

type Props<T> = {
  title: string;
  rows: T[];
  columns: Column<T>[];
  searchPlaceholder?: string;
  filter?: (row: T, q: string) => boolean;
  pageSize?: number;
};

export function DataTable<T>({ title, rows, columns, searchPlaceholder = "Buscar...", filter, pageSize = 10 }: Props<T>) {
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);
  const [sort, setSort] = useState<{ key: string; dir: "asc" | "desc" } | null>(null);

  const filtered = useMemo(() => {
    if (!q.trim()) return rows;
    if (!filter) return rows;
    return rows.filter((row) => filter(row, q.toLowerCase()));
  }, [rows, q, filter]);

  const sorted = useMemo(() => {
    if (!sort) return filtered;
    const column = columns.find((c) => c.key === sort.key);
    if (!column?.sortValue) return filtered;
    return [...filtered].sort((a, b) => {
      const av = column.sortValue ? column.sortValue(a) : "";
      const bv = column.sortValue ? column.sortValue(b) : "";
      if (av < bv) return sort.dir === "asc" ? -1 : 1;
      if (av > bv) return sort.dir === "asc" ? 1 : -1;
      return 0;
    });
  }, [filtered, sort, columns]);

  const pages = Math.max(1, Math.ceil(sorted.length / pageSize));
  const pageRows = sorted.slice((page - 1) * pageSize, page * pageSize);

  return (
    <section className="panel-soft fade-up p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <h3 className="text-lg font-semibold text-slate-100">{title}</h3>
        <input
          value={q}
          onChange={(e) => {
            setPage(1);
            setQ(e.target.value);
          }}
          placeholder={searchPlaceholder}
          className="rounded-md border border-border bg-slate-950/50 px-3 py-2 text-sm outline-none transition focus:border-accent focus:ring-2 focus:ring-accent/20"
        />
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[860px] text-sm">
          <thead>
            <tr className="border-b border-border text-left text-slate-400">
              {columns.map((col) => (
                <th key={col.key} className="px-2 py-2 font-medium">
                  <button
                    className={col.sortValue ? "inline-flex items-center gap-1 hover:text-slate-200" : "cursor-default"}
                    onClick={() => {
                      if (!col.sortValue) return;
                      setSort((current) => {
                        if (!current || current.key !== col.key) return { key: col.key, dir: "asc" };
                        return { key: col.key, dir: current.dir === "asc" ? "desc" : "asc" };
                      });
                    }}
                  >
                    {col.header}
                    {sort?.key === col.key ? (sort.dir === "asc" ? "↑" : "↓") : ""}
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {pageRows.map((row, idx) => (
              <tr key={idx} className="border-b border-border/40 transition hover:bg-slate-900/30">
                {columns.map((col) => (
                  <td key={`${col.key}-${idx}`} className="px-2 py-2 align-top text-slate-200">
                    {col.render(row)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {sorted.length === 0 ? <p className="py-8 text-center text-sm text-slate-500">Sin datos para los filtros actuales.</p> : null}
      <div className="mt-3 flex items-center justify-end gap-2">
        <button
          onClick={() => setPage((p) => Math.max(1, p - 1))}
          disabled={page === 1}
          className="rounded border border-border px-3 py-1 text-xs disabled:opacity-40"
        >
          Anterior
        </button>
        <span className="text-xs text-slate-400">
          {page}/{pages}
        </span>
        <button
          onClick={() => setPage((p) => Math.min(pages, p + 1))}
          disabled={page >= pages}
          className="rounded border border-border px-3 py-1 text-xs disabled:opacity-40"
        >
          Siguiente
        </button>
      </div>
    </section>
  );
}
