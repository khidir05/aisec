"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { ScanJobItem } from "@/lib/types";

const STATE_BADGE: Record<string, string> = {
  START_TESTING: "bg-slate-100 text-slate-800 dark:bg-slate-800 dark:text-slate-200",
  PROCESS_TESTING_PHASE_1: "bg-teal-100 text-teal-900 dark:bg-teal-950 dark:text-teal-200",
  WAITING_CRUCIAL_KEY: "bg-amber-100 text-amber-900 dark:bg-amber-950 dark:text-amber-200",
  PROCESS_TESTING_CONTINUE: "bg-teal-100 text-teal-900 dark:bg-teal-950 dark:text-teal-200",
  SHOW_REPORTING: "bg-emerald-100 text-emerald-900 dark:bg-emerald-950 dark:text-emerald-200",
  EXPORT_REPORTING_INTO_DOCUMENT: "bg-blue-100 text-blue-900 dark:bg-blue-950 dark:text-blue-200",
  COMPLETED: "bg-emerald-100 text-emerald-900 dark:bg-emerald-950 dark:text-emerald-200",
  FAILED: "bg-red-100 text-red-900 dark:bg-red-950 dark:text-red-200",
  CANCELLED: "bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-400",
};

export default function DashboardPage() {
  const [scans, setScans] = useState<ScanJobItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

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

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 border-b border-slate-200 dark:border-slate-800 pb-5 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Security & Performance Scans
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Self-hosted automated security discovery, injection probing, load testing, and AI document export.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={loadScans}
            className="min-h-[42px] rounded border border-slate-300 dark:border-slate-700 px-3.5 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            Refresh
          </button>
          {scans.length > 0 && (
            <button
              type="button"
              disabled={busyId === "ALL"}
              onClick={handleClearHistory}
              className="min-h-[42px] rounded border border-red-300 dark:border-red-800 px-3.5 py-2 text-sm font-medium text-red-700 dark:text-red-300 hover:bg-red-50 dark:hover:bg-red-950/40 disabled:opacity-50"
            >
              {busyId === "ALL" ? "Clearing..." : "Clear History"}
            </button>
          )}
          <Link
            href="/scans/new"
            className="min-h-[42px] inline-flex items-center rounded bg-accent px-4 py-2 text-sm font-semibold text-white hover:bg-accent-hover"
          >
            Configure & Start Testing
          </Link>
        </div>
      </div>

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
            className="mt-4 inline-flex min-h-[42px] items-center rounded bg-accent px-4 py-2 text-sm font-semibold text-white hover:bg-accent-hover"
          >
            Start First Testing Job
          </Link>
        </div>
      )}

      {!loading && !error && scans.length > 0 && (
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
              {scans.map((scan) => (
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
                        className="inline-flex min-h-[34px] items-center rounded border border-slate-300 dark:border-slate-700 px-3 py-1 text-xs font-semibold hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        {scan.state === "WAITING_CRUCIAL_KEY" ? "Input Key & Resume" : "Open Console"}
                      </Link>
                      <button
                        type="button"
                        disabled={busyId === scan.id}
                        onClick={() => handleDeleteScan(scan.id)}
                        className="inline-flex min-h-[34px] items-center rounded border border-red-300 dark:border-red-900 px-2.5 py-1 text-xs font-semibold text-red-700 dark:text-red-300 hover:bg-red-50 dark:hover:bg-red-950/40 disabled:opacity-50"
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
  );
}
