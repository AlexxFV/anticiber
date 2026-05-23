import { severityBadgeClass } from "@/lib/utils";

export function SeverityBadge({ severity }: { severity: string }) {
  return <span className={`rounded-full px-2 py-1 text-xs font-semibold uppercase ${severityBadgeClass(severity)}`}>{severity}</span>;
}

