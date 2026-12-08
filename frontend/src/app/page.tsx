"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import type { ScanJobItem } from "@/lib/types";

const STATE_BADGE: Record<string, string> = {
  START_TESTING: "bg-slate-100 text-slate-800 dark:bg-slate-800 dark:text-slate-200",
  PROCESS_TESTING_PHASE_1: "bg-red-100 text-red-900 dark:bg-red-950/70 dark:text-red-200",
  WAITING_CRUCIAL_KEY: "bg-amber-100 text-amber-900 dark:bg-amber-950 dark:text-amber-200",
  PROCESS_TESTING_CONTINUE: "bg-red-100 text-red-900 dark:bg-red-950/70 dark:text-red-200",
  SHOW_REPORTING: "bg-emerald-100 text-emerald-900 dark:bg-emerald-950 dark:text-emerald-200",
  EXPORT_REPORTING_INTO_DOCUMENT: "bg-blue-100 text-blue-900 dark:bg-blue-950 dark:text-blue-200",
  COMPLETED: "bg-emerald-100 text-emerald-900 dark:bg-emerald-950 dark:text-emerald-200",
  FAILED: "border border-rose-300 bg-rose-100 text-rose-900 dark:border-rose-800 dark:bg-rose-950/80 dark:text-rose-200",
  CANCELLED: "bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-400",
};

const ACTIVE_STATES = new Set([
  "START_TESTING",
  "PROCESS_TESTING_PHASE_1",
  "WAITING_CRUCIAL_KEY",
  "PROCESS_TESTING_CONTINUE",
  "EXPORT_REPORTING_INTO_DOCUMENT",
]);

export default function DashboardPage() {
  const [scans, setScans] = useState<ScanJobItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [stateFilter, setStateFilter] = useState("ALL");

  const loadScans = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.listScans();
      setScans(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scans from backend API.");
    } finally {
      setLoading(false);
    }
  };

  const handleDeleteScan = async (scanId: string) => {
    setBusyId(scanId);
    try {
      await api.deleteScan(scanId);
      setScans((prev) => prev.filter((s) => s.id !== scanId));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete scan.");
    } finally {
      setBusyId(null);
    }
  };

  const handleClearHistory = async () => {
    setBusyId("ALL");
    try {
      await api.clearScanHistory(false);
      await loadScans();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to clear scan history.");
    } finally {
      setBusyId(null);
    }
  };

  useEffect(() => {
    loadScans();
  }, []);

  const stats = useMemo(() => {
    const active = scans.filter((s) => ACTIVE_STATES.has(s.state)).length;
    const completed = scans.filter((s) => s.state === "SHOW_REPORTING" || s.state === "COMPLETED").length;
    const failed = scans.filter((s) => s.state === "FAILED").length;
    return { total: scans.length, active, completed, failed };
  }, [scans]);

  const filteredScans = useMemo(() => {
    const q = query.trim().toLowerCase();
    return scans.filter((s) => {
      if (stateFilter === "ACTIVE" && !ACTIVE_STATES.has(s.state)) return false;
      if (stateFilter === "DONE" && s.state !== "SHOW_REPORTING" && s.state !== "COMPLETED") return false;
      if (stateFilter === "FAILED" && s.state !== "FAILED") return false;
      if (q && !s.target_url.toLowerCase().includes(q) && !s.id.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [scans, query, stateFilter]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 border-b border-slate-200 dark:border-slate-800 pb-5 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Security &amp; Performance Scans
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Self-hosted browser-driven discovery, injection probing, load testing, and AI document export.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={loadScans}
            className="min-h-[44px] rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3.5 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            Refresh
          </button>
          {scans.length > 0 && (
            <button
              type="button"
              disabled={busyId === "ALL"}
              onClick={handleClearHistory}
              className="min-h-[44px] rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3.5 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 hover:border-red-400 hover:bg-red-50 hover:text-red-800 dark:hover:border-red-800 dark:hover:bg-red-950/40 dark:hover:text-red-200 disabled:opacity-50"
            >
              {busyId === "ALL" ? "Clearing..." : "Clear History"}
            </button>
          )}
          <Link
            href="/scans/new"
            className="min-h-[44px] inline-flex items-center rounded bg-accent px-4 py-2 text-sm font-semibold text-white hover:bg-accent-hover transition-colors"
          >
            Configure &amp; Start Testing
          </Link>
        </div>
      </div>

      {!loading && !error && scans.length > 0 && (
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3">
            <div className="text-xs font-medium text-slate-600 dark:text-slate-400">Total Scans</div>
            <div className="mt-1 font-mono text-2xl font-bold text-slate-900 dark:text-slate-100">{stats.total}</div>
          </div>
          <div
            className={`rounded-lg border bg-white dark:bg-slate-900 px-4 py-3 ${
              stats.active > 0
                ? "border-l-4 border-slate-200 border-l-accent dark:border-slate-800 dark:border-l-red-500"
                : "border-slate-200 dark:border-slate-800"
            }`}
          >
            <div className="text-xs font-medium text-slate-600 dark:text-slate-400">Active / Waiting</div>
            <div className="mt-1 font-mono text-xl font-bold text-red-700 dark:text-red-300">{stats.active}</div>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3">
            <div className="text-xs font-medium text-slate-600 dark:text-slate-400">Reports Ready</div>
            <div className="mt-1 font-mono text-xl font-bold text-emerald-700 dark:text-emerald-300">{stats.completed}</div>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3">
            <div className="text-xs font-medium text-slate-600 dark:text-slate-400">Failed</div>
            <div className="mt-1 font-mono text-xl font-bold text-slate-800 dark:text-slate-200">{stats.failed}</div>
          </div>
        </div>
      )}

      {loading && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-8 text-center text-sm text-slate-600 dark:text-slate-400">
          Loading scan jobs...
        </div>
      )}

      {!loading && error && (
        <div className="rounded-lg border border-red-300 dark:border-red-900 bg-red-50 dark:bg-red-950/30 p-5 text-sm text-red-800 dark:text-red-200">
          <div className="font-semibold">Backend Connection Error</div>
          <p className="mt-1">{error}</p>
        </div>
      )}

      {!loading && !error && scans.length === 0 && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-10 text-center">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">No scans recorded yet</h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Launch your first authorized security and load test to inspect findings and generate reports.
          </p>
          <Link
            href="/scans/new"
            className="mt-4 inline-flex min-h-[44px] items-center rounded bg-accent px-4 py-2 text-sm font-semibold text-white hover:bg-accent-hover"
          >
            Start First Testing Job
          </Link>
        </div>
      )}

      {!loading && !error && scans.length > 0 && (
        <div className="space-y-3">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <input
              type="search"
              aria-label="Filter scans by target URL or scan ID"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search target URL or scan ID..."
              className="w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm sm:max-w-sm"
            />
            <select
              aria-label="Filter scans by state"
              value={stateFilter}
              onChange={(e) => setStateFilter(e.target.value)}
              className="min-h-[40px] rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs font-medium"
            >
              <option value="ALL">All States ({scans.length})</option>
              <option value="ACTIVE">Active / Waiting ({stats.active})</option>
              <option value="DONE">Completed / Reporting ({stats.completed})</option>
              <option value="FAILED">Failed ({stats.failed})</option>
            </select>
          </div>

          {filteredScans.length === 0 ? (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 text-center text-sm text-slate-600 dark:text-slate-400">
              No scans match your filter.{" "}
              <button
                type="button"
                onClick={() => {
                  setQuery("");
                  setStateFilter("ALL");
                }}
                className="font-semibold text-accent underline underline-offset-2 hover:text-accent-hover"
              >
                Reset filter
              </button>
            </div>
          ) : (
            <div className="overflow-x-auto rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-xs uppercase tracking-wide text-slate-600 dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Scan ID</th>
                    <th className="px-4 py-3">Target URL</th>
                    <th className="px-4 py-3">State</th>
                    <th className="px-4 py-3">Secret Mode</th>
                    <th className="px-4 py-3">Created</th>
                    <th className="px-4 py-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {filteredScans.map((scan) => (
                    <tr key={scan.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                      <td className="px-4 py-3 font-mono text-xs font-semibold">{scan.id}</td>
                      <td className="max-w-xs truncate px-4 py-3 font-mono text-xs">{scan.target_url}</td>
                      <td className="px-4 py-3">
                        <span
                          className={`inline-block rounded px-2 py-0.5 font-mono text-xs font-semibold ${
                            STATE_BADGE[scan.state] || STATE_BADGE.START_TESTING
                          }`}
                        >
                          {scan.state}
                        </span>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs">{scan.secret_mode}</td>
                      <td className="px-4 py-3 text-xs text-slate-600 dark:text-slate-400">
                        {scan.created_at ? new Date(scan.created_at).toLocaleString() : "-"}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-2">
                          <Link
                            href={`/scans/${scan.id}`}
                            className={`inline-flex min-h-[38px] items-center rounded px-3 py-1.5 text-xs font-semibold transition-colors ${
                              scan.state === "WAITING_CRUCIAL_KEY"
                                ? "bg-amber-600 text-white hover:bg-amber-700"
                                : "border border-slate-300 dark:border-slate-700 hover:border-red-300 hover:bg-red-50 hover:text-red-800 dark:hover:border-red-800 dark:hover:bg-red-950/40 dark:hover:text-red-200"
                            }`}
                          >
                            {scan.state === "WAITING_CRUCIAL_KEY" ? "Input Key & Resume" : "Open Console"}
                          </Link>
                          <button
                            type="button"
                            disabled={busyId === scan.id}
                            onClick={() => handleDeleteScan(scan.id)}
                            className="inline-flex min-h-[38px] items-center rounded border border-slate-300 dark:border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:border-red-400 hover:bg-red-50 hover:text-red-800 dark:hover:border-red-800 dark:hover:bg-red-950/40 dark:hover:text-red-200 disabled:opacity-50"
                          >
                            {busyId === scan.id ? "..." : "Delete"}
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
