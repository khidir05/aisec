"use client";

import { useParams, useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import { CrucialKeyModal } from "@/components/CrucialKeyModal";
import { DevToolsViewer } from "@/components/DevToolsViewer";
import { ReportExporter } from "@/components/ReportExporter";
import { ScanStepper } from "@/components/ScanStepper";
import { api } from "@/lib/api";
import type {
  BrowserFrameEvent,
  ReportDocumentItem,
  ScanJobItem,
  ScanLogItem,
  SecretMode,
  UnifiedReport,
} from "@/lib/types";

export default function ScanDetailPage() {
  const params = useParams<{ id: string }>();
  const router = useRouter();
  const scanId = params.id;

  const [scan, setScan] = useState<ScanJobItem | null>(null);
  const scanState = scan?.state;
  const [report, setReport] = useState<UnifiedReport | null>(null);
  const [logs, setLogs] = useState<ScanLogItem[]>([]);
  const [latestFrame, setLatestFrame] = useState<BrowserFrameEvent | null>(null);
  const [browserViewMode, setBrowserViewMode] = useState<"off" | "screencast" | "novnc">("off");
  const [modalOpen, setModalOpen] = useState(false);
  const modalDismissedRef = useRef(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const fetchAll = useCallback(async () => {
    try {
      const [job, logList] = await Promise.all([api.getScan(scanId), api.getScanLogs(scanId)]);
      setScan(job);
      setLogs(logList);
      if (job.state === "WAITING_CRUCIAL_KEY") {
        if (!modalDismissedRef.current) {
          setModalOpen(true);
        }
      } else {
        modalDismissedRef.current = false;
      }
      if (job.has_report) {
        const rep = await api.getScanReport(scanId);
        setReport(rep);
      }
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scan details");
    } finally {
      setLoading(false);
    }
  }, [scanId]);

  useEffect(() => {
    fetchAll();
    api
      .getSettings()
      .then((s) => setBrowserViewMode(s.browser_view_mode || "off"))
      .catch(() => {});
    api
      .getScanBrowserFrame(scanId)
      .then((f) => {
        if (f?.available && f.image_b64) {
          setLatestFrame(f);
        }
      })
      .catch(() => {});
  }, [fetchAll, scanId]);

  // WebSocket live stream + safe polling fallback while scan is active
  useEffect(() => {
    let ws: WebSocket | null = null;
    try {
      ws = new WebSocket(api.wsUrl(scanId));
      ws.onmessage = (evt) => {
        try {
          const msg = JSON.parse(evt.data);
          if (msg.type === "log") {
            setLogs((prev) => {
              const incoming: ScanLogItem = {
                level: msg.level,
                phase: msg.phase,
                source: msg.source,
                message: msg.message,
                timestamp: msg.timestamp,
              };
              const last = prev[prev.length - 1];
              if (
                last &&
                last.source === incoming.source &&
                last.message === incoming.message &&
                last.phase === incoming.phase &&
                last.timestamp === incoming.timestamp
              ) {
                return prev;
              }
              return [...prev, incoming];
            });
          } else if (msg.type === "browser_frame") {
            setLatestFrame(msg as BrowserFrameEvent);
          } else if (msg.type === "state_change") {
            fetchAll();
          }
        } catch {
          // ignore malformed event
        }
      };
    } catch {
      // ignore ws failure, polling handles updates
    }

    const timer = setInterval(() => {
      if (
        scanState &&
        !["COMPLETED", "FAILED", "CANCELLED"].includes(scanState)
      ) {
        fetchAll();
      }
    }, 2500);

    return () => {
      clearInterval(timer);
      if (ws) ws.close();
    };
  }, [scanId, scanState, fetchAll]);

  const handleCrucialKeySubmit = async (payload: {
    mode: SecretMode;
    label: string;
    skip: boolean;
      credentials: {
        username?: string;
        password?: string;
        bearer_token?: string;
        cookie?: string;
        custom_headers?: Record<string, string>;
        login_endpoint?: string;
        username_field?: string;
        password_field?: string;
        login_mode?: string;
      };
  }) => {
    const updated = await api.submitCrucialKey(scanId, payload);
    setScan(updated);
    setModalOpen(false);
    await fetchAll();
  };

  const handleCancel = async () => {
    const updated = await api.cancelScan(scanId);
    setScan(updated);
  };

  const handleExported = (doc: ReportDocumentItem) => {
    setScan((prev) =>
      prev
        ? {
            ...prev,
            state: "COMPLETED",
            documents: [doc, ...(prev.documents || [])],
          }
        : prev
    );
    fetchAll();
  };

  if (loading) {
    return (
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-8 text-center text-sm">
        Loading scan workspace...
      </div>
    );
  }

  if (error || !scan) {
    return (
      <div className="rounded-lg border border-red-300 dark:border-red-900 bg-red-50 dark:bg-red-950/30 p-6 text-sm text-red-800 dark:text-red-200">
        {error || "Scan not found"}
      </div>
    );
  }

  const isRunning = ["START_TESTING", "PROCESS_TESTING_PHASE_1", "WAITING_CRUCIAL_KEY", "PROCESS_TESTING_CONTINUE"].includes(
    scan.state
  );

  return (
    <div className="space-y-5">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex items-center gap-2 font-mono text-xs text-slate-500">
            <span>{scan.id}</span>
            <span>|</span>
            <span>Secret Mode: {scan.secret_mode}</span>
          </div>
          <h1 className="mt-1 text-xl font-bold text-slate-900 dark:text-slate-100 break-all">
            {scan.target_url}
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {scan.state === "WAITING_CRUCIAL_KEY" && (
            <button
              type="button"
              onClick={() => {
                modalDismissedRef.current = false;
                setModalOpen(true);
              }}
              className="min-h-[40px] rounded bg-amber-600 px-4 py-2 text-xs font-semibold text-white hover:bg-amber-700"
            >
              Input Crucial Key to Resume
            </button>
          )}
          {isRunning && (
            <button
              type="button"
              onClick={handleCancel}
              className="min-h-[40px] rounded border border-red-300 dark:border-red-800 px-4 py-2 text-xs font-semibold text-red-700 dark:text-red-300 hover:bg-red-50 dark:hover:bg-red-950/40"
            >
              Cancel Scan
            </button>
          )}
          <button
            type="button"
            onClick={async () => {
              await api.deleteScan(scan.id);
              router.push("/");
            }}
            className="min-h-[40px] rounded border border-slate-300 dark:border-slate-700 px-4 py-2 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            Delete History
          </button>
        </div>
      </div>

      <ScanStepper state={scan.state} />

      {scan.state === "FAILED" && scan.error_message && (
        <div className="rounded border border-red-300 dark:border-red-900 bg-red-50 dark:bg-red-950/40 p-4 text-sm text-red-800 dark:text-red-200">
          Scan failed: {scan.error_message}
        </div>
      )}

      <DevToolsViewer
        scanId={scan.id}
        scanState={scan.state}
        isRunning={isRunning}
        report={report}
        logs={logs}
        latestFrame={latestFrame}
        browserViewMode={browserViewMode}
      />

      {scan.has_report && (
        <ReportExporter
          scanId={scan.id}
          pretestConfig={scan.pretest_report_config}
          documents={scan.documents || []}
          onExported={handleExported}
        />
      )}

      <CrucialKeyModal
        open={modalOpen}
        prompt={scan.crucial_key_prompt}
        defaultMode={scan.secret_mode === "PERSISTENT" ? "PERSISTENT" : "EPHEMERAL"}
        onClose={() => {
          modalDismissedRef.current = true;
          setModalOpen(false);
        }}
        onSubmit={handleCrucialKeySubmit}
      />
    </div>
  );
}
