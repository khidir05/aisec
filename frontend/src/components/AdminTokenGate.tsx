"use client";

import { useEffect, useState } from "react";
import { setAdminToken, syncAdminTokenCookie, UNAUTHORIZED_EVENT } from "@/lib/api";

export function AdminTokenGate() {
  const [locked, setLocked] = useState(false);
  const [token, setToken] = useState("");

  useEffect(() => {
    syncAdminTokenCookie();
    const lock = () => setLocked(true);
    window.addEventListener(UNAUTHORIZED_EVENT, lock);
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, lock);
  }, []);

  if (!locked) return null;

  return (
    <div role="dialog" aria-modal="true" aria-labelledby="admin-token-title" className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          setAdminToken(token);
          window.location.reload();
        }}
        className="w-full max-w-md space-y-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5"
      >
        <h2 id="admin-token-title" className="text-base font-bold text-slate-900 dark:text-slate-100">
          Admin token required
        </h2>
        <p className="text-xs text-slate-600 dark:text-slate-400">
          Enter the token the installer printed. To see it again, check <span className="font-mono">AISEC_ADMIN_TOKEN</span> in your{" "}
          <span className="font-mono">.env</span>, or if that is empty run{" "}
          <span className="font-mono">docker compose exec backend python -m app.core.admin_auth</span>.
        </p>
        <input
          type="password"
          autoFocus
          required
          value={token}
          onChange={(e) => setToken(e.target.value)}
          aria-label="Admin token"
          className="w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
        />
        <button type="submit" className="min-h-[44px] w-full rounded bg-accent px-4 py-2 text-sm font-semibold text-white hover:bg-accent-hover">
          Unlock dashboard
        </button>
      </form>
    </div>
  );
}
