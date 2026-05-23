import type { Metadata } from "next";

import "./globals.css";
import { MobileNav } from "@/components/mobile-nav";
import { Sidebar } from "@/components/sidebar";

export const metadata: Metadata = {
  title: "anticiber · Threat Intelligence Platform",
  description: "Inteligencia de amenazas en tiempo real y monitorización SOC defensiva."
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="es" className="dark">
      <body>
        <div className="pointer-events-none fixed left-[-120px] top-[80px] z-[-1] h-72 w-72 rounded-full bg-accent/20 blur-3xl" />
        <div className="pointer-events-none fixed bottom-[-120px] right-[-90px] z-[-1] h-80 w-80 rounded-full bg-critical/10 blur-3xl" />
        <div className="mx-auto flex max-w-[1600px] gap-4 p-4 lg:gap-6">
          <div className="hidden lg:block">
            <Sidebar />
          </div>
          <main className="w-full space-y-4">
            <MobileNav />
            {children}
          </main>
        </div>
      </body>
    </html>
  );
}
