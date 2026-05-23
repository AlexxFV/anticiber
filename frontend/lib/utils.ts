import { clsx } from "clsx";

export function severityBadgeClass(severity: string): string {
  switch (severity) {
    case "critica":
      return "badge-severity-critica";
    case "alta":
      return "badge-severity-alta";
    case "media":
      return "badge-severity-media";
    default:
      return "badge-severity-baja";
  }
}

export function cn(...values: Array<string | false | null | undefined>): string {
  return clsx(values);
}

export function formatDate(value?: string | null): string {
  if (!value) return "-";
  return new Date(value).toLocaleString("es-ES", { dateStyle: "short", timeStyle: "short" });
}

