"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  AlertTriangle,
  Bot,
  Globe2,
  History,
  Home,
  Link2,
  Radar,
  Settings,
  ShieldAlert,
  Skull
} from "lucide-react";

import { cn } from "@/lib/utils";

const items = [
  { href: "/", label: "Inicio MVP", icon: Home },
  { href: "/ips", label: "IPs maliciosas", icon: ShieldAlert },
  { href: "/urls", label: "URLs maliciosas", icon: Link2 },
  { href: "/phishing", label: "Phishing", icon: AlertTriangle },
  { href: "/c2", label: "Botnets / C2", icon: Bot },
  { href: "/server-attacks", label: "Ataques en servidor", icon: Activity },
  { href: "/ioc-analyzer", label: "Analizador IA", icon: Radar },
  { href: "/osint", label: "OSINT", icon: Globe2 },
  { href: "/malware", label: "Malware", icon: Skull },
  { href: "/history", label: "Histórico", icon: History },
  { href: "/settings", label: "Configuración", icon: Settings }
];

export function Sidebar() {
  const pathname = usePathname();

  return (
    <aside className="panel-soft sticky top-4 h-[calc(100vh-2rem)] w-72 p-4">
      <div className="mb-6 border-b border-border pb-4">
        <p className="text-xs font-mono uppercase tracking-[0.2em] text-accent">PLATAFORMA ACTIVA · FASE 1 + 2</p>
        <h1 className="title-gradient mt-2 text-2xl font-semibold">anticiber</h1>
        <p className="mt-2 text-xs text-slate-400">SOC / Threat Intelligence Platform</p>
      </div>
      <nav className="space-y-2">
        {items.map(({ href, label, icon: Icon }) => {
          const active = pathname === href;
          return (
            <Link
              key={href}
              href={href}
              className={cn(
                "group flex items-center gap-3 rounded-lg border border-transparent px-3 py-2 text-sm text-slate-300 transition hover:border-border hover:bg-slate-950/40",
                active && "border-accent/30 bg-accent/10 text-accent shadow-[0_0_22px_rgba(42,164,244,0.12)]"
              )}
            >
              <Icon size={16} className="transition group-hover:scale-110" />
              <span>{label}</span>
            </Link>
          );
        })}
      </nav>
      <p className="mt-6 rounded-lg border border-amber-400/30 bg-amber-500/10 p-3 text-xs text-amber-200">
        Usar únicamente sobre activos propios o con autorización.
      </p>
    </aside>
  );
}
