"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";

export function TopNav() {
  const pathname = usePathname();
  const [dark, setDark] = useState(false);

  useEffect(() => {
    const saved = typeof window !== "undefined" ? localStorage.getItem("aisec_theme") : null;
    const isDark = saved === "dark";
    setDark(isDark);
    document.documentElement.classList.toggle("dark", isDark);
  }, []);

  const toggleTheme = () => {
    const next = !dark;
    setDark(next);
    document.documentElement.classList.toggle("dark", next);
    localStorage.setItem("aisec_theme", next ? "dark" : "light");
  };

  const navLinks = [
    { href: "/", label: "Dashboard" },
    { href: "/scans/new", label: "Start Testing" },
    { href: "/settings", label: "AI & Settings" },
  ];

  return (
    <header className="sticky top-0 z-30 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-slate-950/95 backdrop-blur-sm">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-2.5 sm:px-6">
        <div className="flex flex-wrap items-center gap-4 sm:gap-6">
          <Link
            href="/"
            aria-label="aisec Dashboard"
            className="inline-flex min-h-[44px] items-center rounded py-1 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600"
          >
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img
              src="/logo/7.png"
              alt="aisec Automated Inspection & Security"
              className="h-9 w-auto object-contain dark:hidden sm:h-10"
            />
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img
              src="/logo/8.png"
              alt="aisec Automated Inspection & Security"
              className="hidden h-9 w-auto object-contain dark:block sm:h-10"
            />
          </Link>

          <nav aria-label="Primary navigation" className="flex flex-wrap items-center gap-1">
            {navLinks.map((item) => {
              const active =
                item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className={`min-h-[44px] inline-flex items-center rounded px-3 py-1.5 text-xs sm:text-sm font-medium transition-colors ${
                    active
                      ? "border border-red-200 bg-red-50 text-red-800 dark:border-red-900 dark:bg-red-950/60 dark:text-red-200"
                      : "border border-transparent text-slate-700 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white"
                  }`}
                >
                  {item.label}
                </Link>
              );
            })}
          </nav>
        </div>

        <button
          type="button"
          onClick={toggleTheme}
          aria-label={dark ? "Switch to light mode" : "Switch to dark mode"}
          className="min-h-[44px] rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200 hover:border-red-300 hover:bg-red-50 hover:text-red-800 dark:hover:border-red-800 dark:hover:bg-red-950/40 dark:hover:text-red-200 transition-colors"
        >
          {dark ? "Light Mode" : "Dark Mode"}
        </button>
      </div>
    </header>
  );
}
