"use client";

import type { ScanState } from "@/lib/types";

const STAGES: { key: ScanState; label: string }[] = [
  { key: "START_TESTING", label: "Start Testing" },
  { key: "PROCESS_TESTING_PHASE_1", label: "Process Testing" },
  { key: "WAITING_CRUCIAL_KEY", label: "Inputing Crucial Key" },
  { key: "PROCESS_TESTING_CONTINUE", label: "Process Testing (Continue)" },
  { key: "SHOW_REPORTING", label: "Show Reporting" },
  { key: "EXPORT_REPORTING_INTO_DOCUMENT", label: "Export Into Document" },
];

const STAGE_ORDER: Record<ScanState, number> = {
  START_TESTING: 0,
  PROCESS_TESTING_PHASE_1: 1,
  WAITING_CRUCIAL_KEY: 2,
  PROCESS_TESTING_CONTINUE: 3,
  SHOW_REPORTING: 4,
  EXPORT_REPORTING_INTO_DOCUMENT: 5,
  COMPLETED: 6,
  FAILED: -1,
  CANCELLED: -1,
};

export function ScanStepper({ state }: { state: ScanState }) {
  const currentIdx = STAGE_ORDER[state] ?? 0;

  return (
    <section
      aria-label="Scan workflow progress"
      className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4"
    >
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
        {STAGES.map((stage, idx) => {
          const isDone = currentIdx > idx || state === "COMPLETED";
          const isActive = currentIdx === idx && state !== "FAILED" && state !== "CANCELLED";
          const isWaitKey = isActive && state === "WAITING_CRUCIAL_KEY";

          return (
            <div
              key={stage.key}
              className={`rounded border px-3 py-2.5 text-xs transition-colors ${
                isWaitKey
                  ? "border-amber-500 bg-amber-50 text-amber-900 dark:bg-amber-950/40 dark:text-amber-200"
                  : isActive
                  ? "border-accent bg-red-50 text-red-900 dark:border-red-600 dark:bg-red-950/50 dark:text-red-200"
                  : isDone
                  ? "border-emerald-300 bg-emerald-50/70 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/30 dark:text-emerald-300"
                  : "border-slate-200 bg-slate-50 text-slate-600 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-400"
              }`}
            >
              <div className="flex items-center justify-between font-mono text-[11px] opacity-80">
                <span>0{idx + 1}</span>
                <span>{isDone ? "DONE" : isActive ? "ACTIVE" : "PENDING"}</span>
              </div>
              <div className="mt-1 font-semibold leading-snug">{stage.label}</div>
            </div>
          );
        })}
      </div>
    </section>
  );
}
