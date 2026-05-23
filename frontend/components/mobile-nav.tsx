"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

const items = [
  ["Inicio", "/"],
  ["IPs", "/ips"],
  ["URLs", "/urls"],
  ["Phishing", "/phishing"],
  ["C2", "/c2"],
  ["Logs", "/server-attacks"],
  ["IA", "/ioc-analyzer"],
  ["OSINT", "/osint"],
  ["Malware", "/malware"],
  ["Histórico", "/history"],
  ["Config", "/settings"]
];

export function MobileNav() {
  const pathname = usePathname();
  return (
    <div className="panel mb-2 flex gap-2 overflow-x-auto p-2 lg:hidden">
      {items.map(([label, href]) => (
        <Link
          key={href}
          href={href}
          className={`whitespace-nowrap rounded-md border px-3 py-1 text-xs ${pathname === href ? "border-accent text-accent" : "border-border text-slate-300"}`}
        >
          {label}
        </Link>
      ))}
    </div>
  );
}
