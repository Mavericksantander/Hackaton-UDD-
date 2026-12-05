import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Aduana para Agentes · Firewall y Caja Negra IA",
  description:
    "Firewall por acción, bóveda de credenciales, presupuesto/caché y caja negra encadenada con SHA-256 para agentes de IA.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="es">
      <body className="min-h-screen antialiased selection:bg-emerald-500/30 selection:text-emerald-200">
        {children}
      </body>
    </html>
  );
}
