import type { Metadata } from "next";
import "./globals.css";
import { AdminTokenGate } from "@/components/AdminTokenGate";
import { TopNav } from "@/components/TopNav";

export const metadata: Metadata = {
  title: "aisec | Self-Hosted Security & Performance Testing",
  description: "Self-hosted automated application security scanning, traffic analysis, and load testing.",
  icons: {
    icon: "/logo/logo.ico",
    shortcut: "/logo/logo.ico",
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body className="min-h-screen antialiased">
        <TopNav />
        <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6">{children}</main>
        <AdminTokenGate />
      </body>
    </html>
  );
}
