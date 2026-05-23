"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { Activity, Bot, Database, ExternalLink, FileText, Globe2, Link2, Radar, Search, Settings, ShieldAlert, Skull } from "lucide-react";

import { TopHeader } from "@/components/top-header";
import { api } from "@/lib/api";

type HealthState = {
  status: string;
  app: string;
  demo_mode: boolean;
};

const primaryFlows = [
  {
    title: "Analizar un IOC",
    href: "/ioc-analyzer",
    icon: Radar,
    goal: "Pega una IP, dominio, URL, hash, email, user agent o línea de log y obtén score, fuentes y recomendaciones.",
    example: "Ejemplo: 185.220.101.8",
    useCase: "Útil para triage rápido en SOC cuando recibes un indicador sospechoso."
  },
  {
    title: "Comprobar una IP",
    href: "/ips",
    icon: ShieldAlert,
    goal: "Consulta reputación, abuse score, país, ASN, reportes y severidad usando AbuseIPDB y fuentes disponibles.",
    example: "Ejemplo: 45.155.204.146",
    useCase: "Útil para decidir si bloquear, vigilar o enriquecer una IP vista en logs."
  },
  {
    title: "Comprobar una URL",
    href: "/urls",
    icon: Link2,
    goal: "Analiza URLs sospechosas, sincroniza URLhaus y clasifica phishing, malware, payload o C2.",
    example: "Ejemplo: login-seguro-empresa.com/verify-account",
    useCase: "Útil para validar enlaces recibidos por correo o detectados en proxy/DNS."
  },
  {
    title: "Analizar logs Nginx",
    href: "/server-attacks",
    icon: Activity,
    goal: "Sube un access.log o usa una ruta local para detectar fuerza bruta, scanners, RCE, SQLi y rutas sensibles.",
    example: "Ejemplo: subir access.log",
    useCase: "Útil para convertir logs web en eventos defensivos accionables."
  }
];

const secondaryWindows = [
  {
    title: "OSINT autorizado",
    href: "/osint",
    icon: Globe2,
    summary: "Crea objetivos permitidos: organización, dominio, emails o repositorios. Ejecuta análisis pasivo y guarda hallazgos.",
    example: "Ejemplo: dominio corporativo propio."
  },
  {
    title: "Malware",
    href: "/malware",
    icon: Skull,
    summary: "Busca hashes y sincroniza muestras recientes. No descarga ni ejecuta malware; solo muestra metadatos defensivos.",
    example: "Ejemplo: SHA256 recibido en una alerta EDR."
  },
  {
    title: "Botnets / C2",
    href: "/c2",
    icon: Bot,
    summary: "Lista infraestructura C2 sincronizada desde feeds. Sirve para vigilancia y correlación, no para análisis manual inicial.",
    example: "Ejemplo: revisar si una IP aparece asociada a familia XWorm."
  },
  {
    title: "Phishing",
    href: "/phishing",
    icon: Search,
    summary: "Vista de campañas y marcas suplantadas generadas desde feeds y URLs clasificadas.",
    example: "Ejemplo: filtrar campañas activas por marca."
  },
  {
    title: "Histórico",
    href: "/history",
    icon: Database,
    summary: "Busca indicadores analizados, filtra por tipo, severidad o fuente y exporta resultados.",
    example: "Ejemplo: revisar todos los IOCs críticos vistos esta semana."
  },
  {
    title: "Configuración",
    href: "/settings",
    icon: Settings,
    summary: "Comprueba API keys, estado de integraciones y límites. Las claves no se guardan en el frontend.",
    example: "Ejemplo: probar VirusTotal o AbuseIPDB antes de analizar."
  }
];

const recommendedOrder = [
  "Configura y prueba API keys en Configuración.",
  "Usa Analizador IOC para cualquier indicador suelto.",
  "Usa IPs o URLs cuando quieras una vista específica y guardar el resultado en su tabla.",
  "Sube logs Nginx para detectar actividad real contra tu servidor.",
  "Consulta Histórico para buscar, filtrar y exportar evidencias."
];

export default function HomePage() {
  const [health, setHealth] = useState<HealthState | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);

  useEffect(() => {
    api
      .health()
      .then(setHealth)
      .catch((error) => setHealthError(error instanceof Error ? error.message : "No se pudo conectar con el backend."));
  }, []);

  return (
    <>
      <TopHeader
        title="Centro operativo anticiber"
        subtitle="MVP directo: analiza indicadores, URLs, IPs, logs, OSINT autorizado y hashes sin depender de un dashboard decorativo."
      />

      <section className="grid gap-3 lg:grid-cols-[1.4fr_0.8fr]">
        <article className="panel-soft glow-ring p-5">
          <p className="text-xs font-mono uppercase tracking-[0.2em] text-accent">Flujo recomendado</p>
          <h3 className="mt-2 text-xl font-semibold">Qué hacer primero para obtener datos útiles</h3>
          <div className="mt-4 grid gap-3 md:grid-cols-5">
            {recommendedOrder.map((step, index) => (
              <div key={step} className="rounded-lg border border-border bg-slate-950/40 p-3">
                <p className="text-lg font-semibold text-accent">{index + 1}</p>
                <p className="mt-2 text-xs text-slate-300">{step}</p>
              </div>
            ))}
          </div>
        </article>

        <aside className="panel-soft p-5">
          <p className="text-xs uppercase tracking-wide text-slate-400">Estado local</p>
          {health ? (
            <div className="mt-3 space-y-2 text-sm">
              <p>
                Backend: <span className="font-semibold text-emerald-300">{health.status}</span>
              </p>
              <p>
                Modo demo: <span className="font-semibold text-amber-300">{health.demo_mode ? "activo" : "desactivado"}</span>
              </p>
              <p className="text-xs text-slate-400">Si una fuente externa no devuelve datos, se muestra el resultado local/heurístico sin inventar inteligencia.</p>
            </div>
          ) : (
            <p className="mt-3 text-sm text-critical">{healthError || "Comprobando conexión con FastAPI..."}</p>
          )}
          <Link
            href="/settings"
            className="mt-4 inline-flex items-center gap-2 rounded-md border border-accent/50 bg-accent/15 px-4 py-2 text-sm text-accent transition hover:bg-accent/25"
          >
            Revisar integraciones
            <ExternalLink size={14} />
          </Link>
        </aside>
      </section>

      <section className="grid gap-4 xl:grid-cols-4">
        {primaryFlows.map(({ title, href, icon: Icon, goal, example, useCase }) => (
          <Link key={title} href={href} className="panel-soft fade-up block p-5 transition hover:-translate-y-1 hover:border-accent/40">
            <div className="flex items-center justify-between">
              <Icon className="text-accent" size={22} />
              <span className="rounded-full border border-emerald-400/30 bg-emerald-500/10 px-2 py-1 text-[10px] font-semibold text-emerald-300">
                ACCIÓN PRINCIPAL
              </span>
            </div>
            <h3 className="mt-4 text-lg font-semibold">{title}</h3>
            <p className="mt-2 text-sm text-slate-300">{goal}</p>
            <p className="mt-3 rounded-md border border-border bg-slate-950/50 p-2 font-mono text-xs text-slate-300">{example}</p>
            <p className="mt-3 text-xs text-slate-500">{useCase}</p>
          </Link>
        ))}
      </section>

      <section className="panel-soft p-5">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <p className="text-xs font-mono uppercase tracking-[0.2em] text-accent">Resumen de ventanas</p>
            <h3 className="mt-2 text-xl font-semibold">Qué hace cada módulo y cuándo usarlo</h3>
          </div>
          <p className="max-w-2xl text-xs text-slate-400">
            Se elimina el dashboard como pieza central. La plataforma queda orientada a acciones concretas y evidencias guardadas.
          </p>
        </div>

        <div className="mt-5 grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {secondaryWindows.map(({ title, href, icon: Icon, summary, example }) => (
            <Link key={title} href={href} className="rounded-xl border border-border bg-slate-950/35 p-4 transition hover:border-accent/40 hover:bg-slate-950/55">
              <div className="flex items-center gap-3">
                <Icon className="text-accent" size={18} />
                <h4 className="font-semibold">{title}</h4>
              </div>
              <p className="mt-3 text-sm text-slate-300">{summary}</p>
              <p className="mt-3 font-mono text-xs text-slate-500">{example}</p>
            </Link>
          ))}
        </div>
      </section>

      <section className="panel-soft border-amber-400/30 p-5">
        <div className="flex gap-3">
          <FileText className="mt-0.5 text-amber-300" size={18} />
          <div>
            <h3 className="font-semibold text-amber-200">Uso correcto</h3>
            <p className="mt-1 text-sm text-slate-300">
              Usa la herramienta solo sobre activos propios o con autorización. Su objetivo es detección, enriquecimiento, monitorización y respuesta defensiva.
            </p>
          </div>
        </div>
      </section>
    </>
  );
}
