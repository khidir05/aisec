"use client";

import Link from "next/link";
import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "@/lib/api";
import type {
  BrowserFrameEvent,
  FindingItem,
  NetworkEventItem,
  ScanLogItem,
  Severity,
  UnifiedReport,
} from "@/lib/types";

type ViewerTab = "issues" | "network" | "performance" | "console" | "browser";

const SEVERITY_BADGE: Record<Severity, string> = {
  CRITICAL: "bg-red-100 text-red-800 border-red-300 dark:bg-red-950/60 dark:text-red-200 dark:border-red-800",
  HIGH: "bg-orange-100 text-orange-800 border-orange-300 dark:bg-orange-950/60 dark:text-orange-200 dark:border-orange-800",
  MEDIUM: "bg-amber-100 text-amber-800 border-amber-300 dark:bg-amber-950/60 dark:text-amber-200 dark:border-amber-800",
  LOW: "bg-blue-100 text-blue-800 border-blue-300 dark:bg-blue-950/60 dark:text-blue-200 dark:border-blue-800",
  INFO: "bg-slate-100 text-slate-700 border-slate-300 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700",
};

const TOOL_LABEL: Record<string, string> = {
  zap: "Web Scanner",
  playwright: "Browser Explorer",
  sqlmap: "SQL Probe",
  "rust-inject": "Rust Fast Injector",
  burp: "Traffic Import",
  k6: "Load Engine",
  "rust-discover": "Fast Crawler",
  "rust-proxy": "Live Proxy",
};

function formatTool(tool: string): string {
  return TOOL_LABEL[tool] || tool;
}

function formatBytes(bytes: number): string {
  if (!bytes) return "0 B";
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

function formatMs(ms: number): string {
  if (ms === 0) return "0s";
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)}s`;
  if (ms < 1) return `${(ms * 1000).toFixed(0)}µs`;
  return `${ms.toFixed(2)}ms`;
}

const ACCESS_TAG_RE = /^(\[(?:HTTP|PAGE|DOCUMENT|XHR|FETCH|CLICK|HOVER|FORM|SCRIPT|PROBE|LOAD|REDIRECT|CRAWL|INJECT)\])\s*(.*)$/;

function formatLogTime(ts?: string | null): string {
  if (!ts) return "--:--:--";
  const dt = new Date(ts);
  if (Number.isNaN(dt.getTime())) return "--:--:--";
  return dt.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

interface DevToolsViewerProps {
  scanId: string;
  scanState?: string;
  isRunning?: boolean;
  report: UnifiedReport | null;
  logs: ScanLogItem[];
  latestFrame?: BrowserFrameEvent | null;
  browserViewMode?: "off" | "screencast" | "novnc";
}

export function DevToolsViewer({
  scanId,
  scanState,
  isRunning = false,
  report,
  logs,
  latestFrame = null,
  browserViewMode = "off",
}: DevToolsViewerProps) {
  const userPickedTabRef = useRef(false);
  const consoleBoxRef = useRef<HTMLDivElement | null>(null);
  const [tab, setTab] = useState<ViewerTab>(isRunning ? "console" : "issues");
  const [sevFilter, setSevFilter] = useState<string>("ALL");
  const [toolFilter, setToolFilter] = useState<string>("ALL");
  const [selectedFinding, setSelectedFinding] = useState<FindingItem | null>(null);
  const [selectedEndpoint, setSelectedEndpoint] = useState<NetworkEventItem | null>(null);
  const [netSubTab, setNetSubTab] = useState<"inspector" | "repeater" | "decoder" | "comparer">("inspector");
  const [netQuery, setNetQuery] = useState("");
  const [logQuery, setLogQuery] = useState("");
  const [logFilter, setLogFilter] = useState<string>("ALL");
  const [autoScroll, setAutoScroll] = useState<boolean>(true);
  const [pausePreview, setPausePreview] = useState<boolean>(false);
  const [frozenFrame, setFrozenFrame] = useState<BrowserFrameEvent | null>(null);

  const displayedFrame = pausePreview ? frozenFrame || latestFrame : latestFrame;

  useEffect(() => {
    if (!userPickedTabRef.current && isRunning) {
      setTab("console");
    }
  }, [isRunning]);

  // Repeater state
  const [repMethod, setRepMethod] = useState("GET");
  const [repUrl, setRepUrl] = useState("");
  const [repHeaders, setRepHeaders] = useState("{}");
  const [repBody, setRepBody] = useState("");
  const [repResponse, setRepResponse] = useState<string>("");
  const [repLoading, setRepLoading] = useState(false);

  // Decoder state (Base64 / URL / Hex)
  const [decInput, setDecInput] = useState("");
  const [decOutput, setDecOutput] = useState("");

  // Comparer state
  const [cmpLeftId, setCmpLeftId] = useState("");
  const [cmpRightId, setCmpRightId] = useState("");

  const filteredFindings = useMemo(() => {
    if (!report) return [];
    return report.findings.filter((f) => {
      if (sevFilter !== "ALL" && f.severity !== sevFilter) return false;
      if (toolFilter !== "ALL" && f.source_tool !== toolFilter) return false;
      return true;
    });
  }, [report, sevFilter, toolFilter]);

  const filteredEndpoints = useMemo(() => {
    const endpoints = report?.endpoints || [];
    const q = netQuery.trim().toLowerCase();
    if (!q) return endpoints;
    return endpoints.filter((ep) => {
      const urlMatch = ep.url.toLowerCase().includes(q);
      const methodMatch = ep.method.toLowerCase().includes(q);
      const statusMatch = String(ep.status_code).includes(q);
      const toolMatch = (ep.source_tool || "").toLowerCase().includes(q);
      const tagsMatch = (ep.tags || []).some((t) => t.toLowerCase().includes(q));
      return urlMatch || methodMatch || statusMatch || toolMatch || tagsMatch;
    });
  }, [report, netQuery]);

  const consoleStats = useMemo(() => {
    let accessed = 0;
    let warnings = 0;
    let errors = 0;
    for (const l of logs) {
      if (ACCESS_TAG_RE.test(l.message)) accessed += 1;
      if (l.level === "WARN") warnings += 1;
      if (l.level === "ERROR") errors += 1;
    }
    return { total: logs.length, accessed, warnings, errors };
  }, [logs]);

  const filteredLogs = useMemo(() => {
    const q = logQuery.trim().toLowerCase();
    return logs.filter((l) => {
      if (logFilter === "ACCESS" && !ACCESS_TAG_RE.test(l.message)) return false;
      if (logFilter === "WARN_ERROR" && l.level !== "WARN" && l.level !== "ERROR") return false;
      if (
        logFilter !== "ALL" &&
        logFilter !== "ACCESS" &&
        logFilter !== "WARN_ERROR" &&
        l.source !== logFilter
      ) {
        return false;
      }
      if (q) {
        const hay = `${l.phase} ${l.level} ${l.source} ${l.message}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [logs, logFilter, logQuery]);

  useEffect(() => {
    if (!autoScroll || tab !== "console" || !consoleBoxRef.current) return;
    consoleBoxRef.current.scrollTop = consoleBoxRef.current.scrollHeight;
  }, [autoScroll, tab, filteredLogs.length]);

  const loadEndpointIntoRepeater = (ep: NetworkEventItem) => {
    setSelectedEndpoint(ep);
    setRepMethod(ep.method);
    setRepUrl(ep.url);
    setRepHeaders(JSON.stringify(ep.request_headers || {}, null, 2));
    setRepBody(ep.request_body || "");
  };

  const handleReplay = async () => {
    setRepLoading(true);
    setRepResponse("");
    try {
      const parsedHeaders = repHeaders.trim() ? JSON.parse(repHeaders) : {};
      const res = await api.replayRequest({
        scan_id: scanId,
        method: repMethod,
        url: repUrl,
        headers: parsedHeaders,
        body: repBody,
      });
      setRepResponse(
        `HTTP ${res.status_code} (${res.latency_ms} ms)\n\nHeaders:\n${JSON.stringify(res.headers, null, 2)}\n\nBody:\n${res.body}`
      );
    } catch (err) {
      setRepResponse(`Error: ${err instanceof Error ? err.message : "Replay failed"}`);
    } finally {
      setRepLoading(false);
    }
  };

  const runDecoder = (action: "b64_enc" | "b64_dec" | "url_enc" | "url_dec" | "hex_enc" | "hex_dec") => {
    try {
      if (action === "b64_enc") setDecOutput(btoa(unescape(encodeURIComponent(decInput))));
      else if (action === "b64_dec") setDecOutput(decodeURIComponent(escape(atob(decInput.trim()))));
      else if (action === "url_enc") setDecOutput(encodeURIComponent(decInput));
      else if (action === "url_dec") setDecOutput(decodeURIComponent(decInput));
      else if (action === "hex_enc")
        setDecOutput(
          Array.from(new TextEncoder().encode(decInput))
            .map((b) => b.toString(16).padStart(2, "0"))
            .join("")
        );
      else if (action === "hex_dec") {
        const clean = decInput.replace(/\s+/g, "");
        const bytes = new Uint8Array((clean.match(/.{1,2}/g) || []).map((h) => parseInt(h, 16)));
        setDecOutput(new TextDecoder().decode(bytes));
      }
    } catch {
      setDecOutput("Decode error: input format does not match selected encoding.");
    }
  };

  const cmpLeft = report?.endpoints.find((e) => e.id === cmpLeftId);
  const cmpRight = report?.endpoints.find((e) => e.id === cmpRightId);

  return (
    <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
      {/* DevTools-style Top Tab Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 dark:border-slate-800 px-4 py-2">
        <div role="tablist" aria-label="Show Reporting Views" className="flex flex-wrap gap-1">
          {[
            { id: "issues", label: `Issues (${report?.findings.length ?? 0})` },
            { id: "network", label: `Site Map & Network (${report?.endpoints.length ?? 0})` },
            { id: "performance", label: `Load & Performance (${report?.performance_metrics.length ?? 0})` },
            { id: "console", label: `Live Console (${logs.length})`, live: isRunning },
            { id: "browser", label: "Live Browser", live: isRunning && browserViewMode !== "off" },
          ].map((item) => (
            <button
              key={item.id}
              role="tab"
              aria-selected={tab === item.id}
              type="button"
              onClick={() => {
                userPickedTabRef.current = true;
                setTab(item.id as ViewerTab);
              }}
              className={`inline-flex min-h-[38px] items-center gap-1.5 rounded px-3 py-1.5 text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 ${
                tab === item.id
                  ? "bg-accent text-white"
                  : "text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
              }`}
            >
              {item.live && (
                <span
                  aria-hidden="true"
                  className={`h-2 w-2 rounded-full animate-pulse ${tab === item.id ? "bg-white" : "bg-red-600"}`}
                />
              )}
              <span>{item.label}</span>
            </button>
          ))}
        </div>

        {report && (
          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
            <span className="rounded bg-red-100 px-2 py-0.5 text-red-800 dark:bg-red-950/60 dark:text-red-200">
              CRIT {report.summary.critical}
            </span>
            <span className="rounded bg-orange-100 px-2 py-0.5 text-orange-800 dark:bg-orange-950/60 dark:text-orange-200">
              HIGH {report.summary.high}
            </span>
            <span className="rounded bg-amber-100 px-2 py-0.5 text-amber-800 dark:bg-amber-950/60 dark:text-amber-200">
              MED {report.summary.medium}
            </span>
            <span className="rounded bg-blue-100 px-2 py-0.5 text-blue-800 dark:bg-blue-950/60 dark:text-blue-200">
              LOW {report.summary.low}
            </span>
          </div>
        )}
      </div>

      {/* Tab 1: Issues / Vulnerabilities */}
      {tab === "issues" && (
        <div className="p-4">
          {!report ? (
            <p className="text-sm text-slate-600 dark:text-slate-400">
              Report findings will appear here once Phase 2 finishes normalization.
            </p>
          ) : (
            <>
              <div className="mb-3 flex flex-wrap gap-3">
                <select
                  aria-label="Filter by severity"
                  value={sevFilter}
                  onChange={(e) => setSevFilter(e.target.value)}
                  className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs"
                >
                  <option value="ALL">All Severities</option>
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="LOW">LOW</option>
                  <option value="INFO">INFO</option>
                </select>
                <select
                  aria-label="Filter by tool"
                  value={toolFilter}
                  onChange={(e) => setToolFilter(e.target.value)}
                  className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs"
                >
                  <option value="ALL">All Modules</option>
                  <option value="zap">Web Scanner</option>
                  <option value="playwright">Browser Explorer</option>
                  <option value="sqlmap">SQL Probe</option>
                  <option value="rust-inject">Rust Fast Injector</option>
                  <option value="burp">Traffic Import</option>
                  <option value="k6">Load Engine</option>
                  <option value="rust-discover">Fast Crawler</option>
                </select>
              </div>

              {filteredFindings.length === 0 ? (
                <div className="rounded border border-slate-200 dark:border-slate-800 p-6 text-center text-sm text-slate-600 dark:text-slate-400">
                  No findings match the current filter.
                </div>
              ) : (
                <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
                  <div className="max-h-[460px] space-y-2 overflow-y-auto lg:col-span-5">
                    {filteredFindings.map((f) => (
                      <button
                        key={f.id}
                        type="button"
                        onClick={() => setSelectedFinding(f)}
                        className={`w-full rounded border p-3 text-left transition-colors ${
                          selectedFinding?.id === f.id
                            ? "border-accent bg-red-50/60 dark:bg-red-950/30"
                            : "border-slate-200 hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/50"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-xs font-bold text-slate-500 dark:text-slate-400">
                            {f.id} · {formatTool(f.source_tool)}
                          </span>
                          <span className={`rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${SEVERITY_BADGE[f.severity]}`}>
                            {f.severity}
                          </span>
                        </div>
                        <div className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100">{f.title}</div>
                        <div className="mt-0.5 truncate font-mono text-xs text-slate-600 dark:text-slate-400">
                          {f.endpoint}
                        </div>
                      </button>
                    ))}
                  </div>

                  <div className="rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-4 lg:col-span-7">
                    {selectedFinding ? (
                      <div className="space-y-3 text-sm">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <h3 className="font-bold text-slate-900 dark:text-slate-100">{selectedFinding.title}</h3>
                          <span className={`rounded border px-2 py-0.5 font-mono text-xs font-semibold ${SEVERITY_BADGE[selectedFinding.severity]}`}>
                            {selectedFinding.severity}
                          </span>
                        </div>
                        <div className="font-mono text-xs text-slate-600 dark:text-slate-400">
                          Endpoint: {selectedFinding.endpoint}
                          {selectedFinding.parameter ? ` | Param: ${selectedFinding.parameter}` : ""}
                        </div>
                        <div>
                          <div className="text-xs font-semibold uppercase tracking-wide text-slate-500">Description</div>
                          <p className="mt-1 text-slate-700 dark:text-slate-300">{selectedFinding.description}</p>
                        </div>
                        <div>
                          <div className="text-xs font-semibold uppercase tracking-wide text-slate-500">Remediation</div>
                          <p className="mt-1 text-slate-700 dark:text-slate-300">{selectedFinding.remediation}</p>
                        </div>
                        <div>
                          <div className="text-xs font-semibold uppercase tracking-wide text-slate-500">Evidence & Raw Output</div>
                          <pre className="mt-1 max-h-48 overflow-auto rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-2.5 font-mono text-xs">
                            {JSON.stringify(selectedFinding.evidence, null, 2)}
                            {selectedFinding.raw_tool_output ? `\n\n${selectedFinding.raw_tool_output}` : ""}
                          </pre>
                        </div>
                      </div>
                    ) : (
                      <p className="text-sm text-slate-500 dark:text-slate-400">
                        Select a finding on the left to inspect evidence and remediation details.
                      </p>
                    )}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      )}

      {/* Tab 2: Site Map, Network Inspector, Repeater, Decoder, Comparer */}
      {tab === "network" && (
        <div className="p-4">
          <div className="mb-3 flex flex-wrap gap-1 border-b border-slate-200 dark:border-slate-800 pb-2">
            {[
              { id: "inspector", label: "Site Map & Inspector" },
              { id: "repeater", label: "Repeater" },
              { id: "decoder", label: "Decoder" },
              { id: "comparer", label: "Comparer" },
            ].map((sub) => (
              <button
                key={sub.id}
                type="button"
                onClick={() => setNetSubTab(sub.id as typeof netSubTab)}
                className={`min-h-[34px] rounded px-3 py-1 text-xs font-semibold ${
                  netSubTab === sub.id
                    ? "bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900"
                    : "text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
                }`}
              >
                {sub.label}
              </button>
            ))}
          </div>

          {netSubTab === "inspector" && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-1 items-center gap-2 min-w-[240px]">
                  <input
                    type="search"
                    value={netQuery}
                    onChange={(e) => setNetQuery(e.target.value)}
                    placeholder="Filter endpoints by URL, method, status, tag, or module..."
                    aria-label="Filter Site Map endpoints"
                    className="min-h-[40px] w-full max-w-md rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 dark:border-slate-700 dark:bg-slate-950"
                  />
                  {netQuery && (
                    <button
                      type="button"
                      onClick={() => setNetQuery("")}
                      className="min-h-[40px] rounded-md border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
                    >
                      Clear
                    </button>
                  )}
                </div>
                <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
                  {filteredEndpoints.length} of {(report?.endpoints || []).length} endpoints
                </span>
              </div>
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
                <div className="max-h-[440px] overflow-auto rounded border border-slate-200 dark:border-slate-800 lg:col-span-6">
                  <table className="w-full text-left text-xs">
                    <thead className="sticky top-0 bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200">
                      <tr>
                        <th className="px-2.5 py-2">Method</th>
                        <th className="px-2.5 py-2">URL</th>
                        <th className="px-2.5 py-2">Status</th>
                        <th className="px-2.5 py-2">Tags</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                      {filteredEndpoints.map((ep) => (
                        <tr
                          key={ep.id}
                          onClick={() => loadEndpointIntoRepeater(ep)}
                          className={`cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/50 ${
                            selectedEndpoint?.id === ep.id ? "bg-red-50/70 dark:bg-red-950/30" : ""
                          }`}
                        >
                          <td className="px-2.5 py-2 font-mono font-bold">{ep.method}</td>
                          <td className="max-w-[240px] truncate px-2.5 py-2 font-mono">{ep.url}</td>
                          <td className="px-2.5 py-2 font-mono">{ep.status_code}</td>
                          <td className="px-2.5 py-2 font-mono text-[10px]">{ep.tags.join(", ")}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {(!report || report.endpoints.length === 0) ? (
                    <p className="p-4 text-xs text-slate-500">No network endpoints recorded yet.</p>
                  ) : filteredEndpoints.length === 0 ? (
                    <p className="p-4 text-xs text-slate-500">No endpoints match &ldquo;{netQuery}&rdquo;.</p>
                  ) : null}
                </div>

              <div className="rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3 lg:col-span-6">
                {selectedEndpoint ? (
                  <div className="space-y-2 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-bold">
                        {selectedEndpoint.method} {selectedEndpoint.url}
                      </span>
                      <button
                        type="button"
                        onClick={() => setNetSubTab("repeater")}
                        className="rounded bg-accent px-2.5 py-1 font-semibold text-white hover:bg-accent-hover"
                      >
                        Send to Repeater
                      </button>
                    </div>
                    <div className="font-semibold text-slate-500">Request Headers</div>
                    <pre className="max-h-28 overflow-auto rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-2 font-mono">
                      {JSON.stringify(selectedEndpoint.request_headers, null, 2)}
                    </pre>
                    <div className="font-semibold text-slate-500">Response Snippet</div>
                    <pre className="max-h-48 overflow-auto rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-2 font-mono">
                      {selectedEndpoint.response_snippet || "(empty response body)"}
                    </pre>
                  </div>
                ) : (
                  <p className="text-xs text-slate-500">Click an endpoint row to inspect headers and response snippet.</p>
                )}
              </div>
              </div>
            </div>
          )}

          {netSubTab === "repeater" && (
            <div className="space-y-3">
              <div className="flex flex-col gap-2 sm:flex-row">
                <select
                  value={repMethod}
                  onChange={(e) => setRepMethod(e.target.value)}
                  className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
                >
                  <option>GET</option>
                  <option>POST</option>
                  <option>PUT</option>
                  <option>DELETE</option>
                </select>
                <input
                  type="text"
                  value={repUrl}
                  onChange={(e) => setRepUrl(e.target.value)}
                  placeholder="http://localhost:17430/rest/products/search?q=apple"
                  className="flex-1 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
                />
                <button
                  type="button"
                  disabled={repLoading || !repUrl.trim()}
                  onClick={handleReplay}
                  className="min-h-[38px] rounded bg-accent px-4 py-2 text-xs font-semibold text-white hover:bg-accent-hover disabled:opacity-50"
                >
                  {repLoading ? "Sending..." : "Send Request"}
                </button>
              </div>
              <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                <label className="block text-xs font-medium">
                  Headers (JSON)
                  <textarea
                    rows={5}
                    value={repHeaders}
                    onChange={(e) => setRepHeaders(e.target.value)}
                    className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 p-2 font-mono text-xs"
                  />
                </label>
                <label className="block text-xs font-medium">
                  Body
                  <textarea
                    rows={5}
                    value={repBody}
                    onChange={(e) => setRepBody(e.target.value)}
                    className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 p-2 font-mono text-xs"
                  />
                </label>
              </div>
              <pre className="max-h-64 overflow-auto rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3 font-mono text-xs">
                {repResponse || "Response output will appear here."}
              </pre>
            </div>
          )}

          {netSubTab === "decoder" && (
            <div className="space-y-3">
              <textarea
                rows={4}
                value={decInput}
                onChange={(e) => setDecInput(e.target.value)}
                placeholder="Paste Base64, URL-encoded, or Hex payload..."
                className="w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 p-2.5 font-mono text-xs"
              />
              <div className="flex flex-wrap gap-2">
                {[
                  { id: "b64_enc", label: "Base64 Encode" },
                  { id: "b64_dec", label: "Base64 Decode" },
                  { id: "url_enc", label: "URL Encode" },
                  { id: "url_dec", label: "URL Decode" },
                  { id: "hex_enc", label: "Hex Encode" },
                  { id: "hex_dec", label: "Hex Decode" },
                ].map((b) => (
                  <button
                    key={b.id}
                    type="button"
                    onClick={() => runDecoder(b.id as Parameters<typeof runDecoder>[0])}
                    className="min-h-[34px] rounded border border-slate-300 dark:border-slate-700 px-3 py-1 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    {b.label}
                  </button>
                ))}
              </div>
              <pre className="min-h-[96px] overflow-auto rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3 font-mono text-xs">
                {decOutput || "Decoded output appears here."}
              </pre>
            </div>
          )}

          {netSubTab === "comparer" && (
            <div className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <select
                  value={cmpLeftId}
                  onChange={(e) => setCmpLeftId(e.target.value)}
                  className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
                >
                  <option value="">Select Left Response</option>
                  {(report?.endpoints || []).map((ep) => (
                    <option key={ep.id} value={ep.id}>
                      {ep.id}: {ep.method} {ep.url} [{ep.status_code}]
                    </option>
                  ))}
                </select>
                <select
                  value={cmpRightId}
                  onChange={(e) => setCmpRightId(e.target.value)}
                  className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
                >
                  <option value="">Select Right Response</option>
                  {(report?.endpoints || []).map((ep) => (
                    <option key={ep.id} value={ep.id}>
                      {ep.id}: {ep.method} {ep.url} [{ep.status_code}]
                    </option>
                  ))}
                </select>
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <pre className="max-h-64 overflow-auto rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3 font-mono text-xs">
                  {cmpLeft ? `Status: ${cmpLeft.status_code} | ${cmpLeft.latency_ms}ms\n\n${cmpLeft.response_snippet}` : "Left response"}
                </pre>
                <pre className="max-h-64 overflow-auto rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3 font-mono text-xs">
                  {cmpRight ? `Status: ${cmpRight.status_code} | ${cmpRight.latency_ms}ms\n\n${cmpRight.response_snippet}` : "Right response"}
                </pre>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Tab 3: Load & Performance */}
      {tab === "performance" && (
        <div className="p-4">
          {!report || report.performance_metrics.length === 0 ? (
            <p className="text-sm text-slate-600 dark:text-slate-400">
              No load & performance metrics recorded for this scan yet.
            </p>
          ) : (
            <div className="space-y-5">
              <div className="text-xs font-semibold uppercase tracking-wide text-slate-500">
                Overall Performance Score:{" "}
                <span className="font-mono text-slate-900 dark:text-slate-100">{report.summary.performance_score}</span>
              </div>
              <div className="space-y-4">
                {report.performance_metrics.map((m, idx) => (
                  <div
                    key={idx}
                    className="rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-4 space-y-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="truncate font-mono text-xs font-bold">{m.endpoint}</span>
                      <span
                        className={`rounded px-2 py-0.5 font-mono text-[11px] font-semibold ${
                          m.thresholds_passed
                            ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200"
                            : "bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-200"
                        }`}
                      >
                        {m.thresholds_passed ? "THRESHOLDS PASS" : "THRESHOLDS FAIL"}
                      </span>
                    </div>

                    {/* Top Execution Summary Grid */}
                    <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-5 font-mono text-xs">
                      <div>
                        <div className="text-[11px] text-slate-500">max_vus / steps</div>
                        <div className="font-bold">
                          {m.vus} VUs / {m.k6_steps || 1} step(s)
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-slate-500">max_safe_vus</div>
                        <div className="font-bold text-emerald-700 dark:text-emerald-300">
                          {m.max_safe_vus ?? m.vus} VUs
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-slate-500">breaking_point</div>
                        <div className={`font-bold ${m.breaking_point_step ? "text-red-700 dark:text-red-300" : "text-slate-700 dark:text-slate-300"}`}>
                          {m.breaking_point_step ? `Step ${m.breaking_point_step}/${m.k6_steps || 1} (${m.breaking_point_vus} VUs)` : "None (Stable)"}
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-slate-500">duration</div>
                        <div className="font-bold">{m.duration_seconds}s</div>
                      </div>
                      <div>
                        <div className="text-[11px] text-slate-500">http_reqs</div>
                        <div className="font-bold">
                          {m.total_requests} ({m.rps}/s)
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-slate-500">iterations</div>
                        <div className="font-bold">
                          {m.iterations ?? m.total_requests} ({m.iterations_per_sec ?? m.rps}/s)
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-slate-500">data_received</div>
                        <div className="font-bold">
                          {formatBytes(m.data_received_bytes || 0)} ({formatBytes(Math.round(m.data_received_rate_bps || 0))}/s)
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-slate-500">data_sent</div>
                        <div className="font-bold">
                          {formatBytes(m.data_sent_bytes || 0)} ({formatBytes(Math.round(m.data_sent_rate_bps || 0))}/s)
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-slate-500">error_rate</div>
                        <div className="font-bold">{m.error_rate_percent}%</div>
                      </div>
                      <div>
                        <div className="text-[11px] text-slate-500">HTTP 429</div>
                        <div className="font-bold">{m.rate_limited_429_count}</div>
                      </div>
                    </div>

                    {m.total_requests === 0 && (
                      <div className="rounded border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200">
                        No HTTP requests were completed for this target. Check runner logs or target reachability.
                      </div>
                    )}

                    {m.breaking_point_step && m.breaking_reason && (
                      <div className="rounded border border-red-300 bg-red-50 px-3 py-2 text-xs text-red-900 dark:border-red-900 dark:bg-red-950/40 dark:text-red-200">
                        <span className="font-bold">Breaking Point Detected at Step {m.breaking_point_step}/{m.k6_steps || 1}:</span>{" "}
                        {m.breaking_reason}
                      </div>
                    )}

                    {/* Step-by-Step Load Ladder Table */}
                    {m.step_breakdown && m.step_breakdown.length > 0 && (
                      <div className="overflow-x-auto rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
                        <div className="border-b border-slate-200 dark:border-slate-800 px-3 py-2 text-[11px] font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-300">
                          Step-by-Step Load Ladder
                        </div>
                        <table className="w-full text-left font-mono text-xs">
                          <thead className="border-b border-slate-200 dark:border-slate-800 bg-slate-100 dark:bg-slate-800/70 text-[11px] text-slate-600 dark:text-slate-300">
                            <tr>
                              <th className="px-3 py-2">step</th>
                              <th className="px-3 py-2">target_vus</th>
                              <th className="px-3 py-2">duration</th>
                              <th className="px-3 py-2">requests</th>
                              <th className="px-3 py-2">rps</th>
                              <th className="px-3 py-2">avg</th>
                              <th className="px-3 py-2">p95</th>
                              <th className="px-3 py-2">error_%</th>
                              <th className="px-3 py-2">status</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                            {m.step_breakdown.map((st) => (
                              <tr key={st.step}>
                                <td className="px-3 py-1.5 font-semibold">
                                  {st.step}/{st.total_steps}
                                </td>
                                <td className="px-3 py-1.5">{st.target_vus}</td>
                                <td className="px-3 py-1.5">{st.duration_seconds}s</td>
                                <td className="px-3 py-1.5">{st.requests}</td>
                                <td className="px-3 py-1.5">{st.rps}/s</td>
                                <td className="px-3 py-1.5">{formatMs(st.avg_latency_ms)}</td>
                                <td className="px-3 py-1.5">{formatMs(st.p95_latency_ms)}</td>
                                <td className="px-3 py-1.5">{st.error_rate_percent}%</td>
                                <td className="px-3 py-1.5">
                                  <span
                                    className={`rounded px-2 py-0.5 text-[10px] font-bold ${
                                      st.status === "DOWN"
                                        ? "bg-red-100 text-red-800 dark:bg-red-950/70 dark:text-red-200"
                                        : st.status === "DEGRADED"
                                        ? "bg-amber-100 text-amber-800 dark:bg-amber-950/70 dark:text-amber-200"
                                        : st.status === "NO_DATA"
                                        ? "bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300"
                                        : "bg-emerald-100 text-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-200"
                                    }`}
                                  >
                                    {st.status}
                                  </span>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}

                    {/* Detailed Timing Breakdown Table */}
                    {m.timings && Object.keys(m.timings).length > 0 && (
                      <div className="overflow-x-auto rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
                        <table className="w-full text-left font-mono text-xs">
                          <thead className="border-b border-slate-200 dark:border-slate-800 bg-slate-100 dark:bg-slate-800/70 text-[11px] text-slate-600 dark:text-slate-300">
                            <tr>
                              <th className="px-3 py-2">metric</th>
                              <th className="px-3 py-2">avg</th>
                              <th className="px-3 py-2">min</th>
                              <th className="px-3 py-2">med</th>
                              <th className="px-3 py-2">max</th>
                              <th className="px-3 py-2">p(90)</th>
                              <th className="px-3 py-2">p(95)</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                            {Object.entries(m.timings).map(([metricName, t]) => (
                              <tr key={metricName}>
                                <td className="px-3 py-1.5 font-semibold text-red-700 dark:text-red-300">{metricName}</td>
                                <td className="px-3 py-1.5">{formatMs(t.avg)}</td>
                                <td className="px-3 py-1.5">{formatMs(t.min)}</td>
                                <td className="px-3 py-1.5">{formatMs(t.med)}</td>
                                <td className="px-3 py-1.5">{formatMs(t.max)}</td>
                                <td className="px-3 py-1.5">{formatMs(t.p90)}</td>
                                <td className="px-3 py-1.5 font-semibold">{formatMs(t.p95)}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Tab 4: Live Console & Access Monitor */}
      {tab === "console" && (
        <div className="p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 px-3 py-2 text-xs">
            <div className="flex flex-wrap items-center gap-3 font-mono">
              <span className="font-semibold text-slate-800 dark:text-slate-200">
                {isRunning ? `Streaming Live (${scanState || "ACTIVE"})` : "Scan Activity Log"}
              </span>
              <span className="text-slate-600 dark:text-slate-400">Events: {consoleStats.total}</span>
              <span className="text-emerald-700 dark:text-emerald-400">Accessed: {consoleStats.accessed}</span>
              <span className="text-amber-700 dark:text-amber-300">Warnings: {consoleStats.warnings}</span>
              <span className="text-red-700 dark:text-red-400">Errors: {consoleStats.errors}</span>
            </div>
            <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={autoScroll}
                onChange={(e) => setAutoScroll(e.target.checked)}
                className="h-4 w-4 accent-red-700"
              />
              Follow live output
            </label>
          </div>

          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex flex-1 items-center gap-2">
              <input
                type="search"
                value={logQuery}
                onChange={(e) => setLogQuery(e.target.value)}
                placeholder="Filter accessed URL, HTTP method, status, or module..."
                aria-label="Filter live console logs"
                className="min-h-[40px] w-full max-w-md rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 dark:border-slate-700 dark:bg-slate-950"
              />
              {(logQuery || logFilter !== "ALL") && (
                <button
                  type="button"
                  onClick={() => {
                    setLogQuery("");
                    setLogFilter("ALL");
                  }}
                  className="min-h-[40px] rounded-md border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
                >
                  Clear
                </button>
              )}
            </div>
            <select
              aria-label="Filter console events by type or module"
              value={logFilter}
              onChange={(e) => setLogFilter(e.target.value)}
              className="min-h-[40px] rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 dark:border-slate-700 dark:bg-slate-950"
            >
              <option value="ALL">All Console Events ({logs.length})</option>
              <option value="ACCESS">URLs &amp; Actions Accessed ({consoleStats.accessed})</option>
              <option value="playwright">Browser Explorer (Playwright)</option>
              <option value="zap">HTTP / Deep Crawler</option>
              <option value="sqlmap">SQL Probe</option>
              <option value="k6">Load Engine</option>
              <option value="WARN_ERROR">Warnings &amp; Errors ({consoleStats.warnings + consoleStats.errors})</option>
            </select>
          </div>

          {report?.errors && report.errors.length > 0 && (
            <div className="rounded border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/30 p-3">
              <div className="text-xs font-bold text-red-800 dark:text-red-200">Tool Errors</div>
              <ul className="mt-1 space-y-1 font-mono text-xs text-red-700 dark:text-red-300">
                {report.errors.map((e, i) => (
                  <li key={i}>{e}</li>
                ))}
              </ul>
            </div>
          )}

          <div
            ref={consoleBoxRef}
            className="max-h-[460px] overflow-auto rounded border border-slate-200 dark:border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-200"
          >
            {filteredLogs.length === 0 ? (
              <div className="text-slate-400">
                {logs.length === 0
                  ? isRunning
                    ? "Waiting for first crawler and scanner access events..."
                    : "No console events logged yet."
                  : "No console events match the active filter."}
              </div>
            ) : (
              filteredLogs.map((l, idx) => {
                const tagMatch = l.message.match(ACCESS_TAG_RE);
                const accessTag = tagMatch?.[1];
                const restMessage = tagMatch?.[2] ?? l.message;
                const tagColor =
                  accessTag === "[CLICK]" || accessTag === "[HOVER]" || accessTag === "[FORM]" || accessTag === "[REDIRECT]"
                    ? "text-amber-300"
                    : accessTag === "[XHR]" || accessTag === "[FETCH]" || accessTag === "[SCRIPT]"
                    ? "text-cyan-300"
                    : accessTag === "[PROBE]" || accessTag === "[LOAD]"
                    ? "text-rose-300"
                    : "text-emerald-300";
                return (
                  <div key={idx} className="border-b border-slate-900/80 py-1 whitespace-pre-wrap break-all last:border-b-0">
                    <span className="text-slate-500">[{formatLogTime(l.timestamp)}]</span>{" "}
                    <span className="text-slate-500">[{l.phase}]</span>{" "}
                    <span
                      className={
                        l.level === "ERROR"
                          ? "font-semibold text-red-400"
                          : l.level === "WARN"
                          ? "font-semibold text-amber-300"
                          : "font-semibold text-sky-300"
                      }
                    >
                      {l.level}
                    </span>{" "}
                    <span className="text-slate-400">({l.source})</span>{" "}
                    {accessTag ? (
                      <>
                        <span className={`font-bold ${tagColor}`}>{accessTag}</span>{" "}
                        <span className="text-slate-100">{restMessage}</span>
                      </>
                    ) : (
                      <span className="text-slate-200">{l.message}</span>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}

      {/* Tab 5: Live Visual Browser (Option 1: CDP Screencast, Option 2: Interactive noVNC) */}
      {tab === "browser" && (
        <div className="p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 px-3 py-2 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-slate-800 dark:text-slate-200">Chromium Visual Mode:</span>
              <span className="rounded bg-slate-200 px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-800 dark:bg-slate-800 dark:text-slate-200">
                {browserViewMode === "novnc"
                  ? "Interactive noVNC"
                  : browserViewMode === "screencast"
                  ? "Live Visual Stream (CDP)"
                  : "Off (Headless)"}
              </span>
              {displayedFrame?.action && (
                <span className="rounded bg-red-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-red-800 dark:bg-red-950/60 dark:text-red-200">
                  {displayedFrame.action}
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {browserViewMode === "screencast" && (
                <button
                  type="button"
                  onClick={() => {
                    if (!pausePreview) {
                      setFrozenFrame(latestFrame);
                    }
                    setPausePreview((p) => !p);
                  }}
                  className="rounded border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-[11px] font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  {pausePreview ? "Resume Stream" : "Pause Stream"}
                </button>
              )}
              <Link
                href="/settings"
                className="rounded border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-[11px] font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Change Mode in Settings
              </Link>
            </div>
          </div>

          {browserViewMode === "novnc" && isRunning ? (
            <div className="overflow-hidden rounded-lg border border-slate-300 dark:border-slate-800 bg-black">
              <iframe
                title="Interactive Chromium (noVNC)"
                src={`/api/browser/novnc/client/vnc.html?${api.novncWsParams()}`}
                className="h-[540px] w-full border-0"
              />
            </div>
          ) : displayedFrame?.image_b64 ? (
            <div className="overflow-hidden rounded-lg border border-slate-300 dark:border-slate-800 bg-slate-950">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-slate-900 px-3 py-1.5 font-mono text-[11px] text-slate-300">
                <span className="truncate">URL: {displayedFrame.url || "-"}</span>
                {displayedFrame.timestamp && (
                  <span className="shrink-0 text-slate-500">{formatLogTime(displayedFrame.timestamp)}</span>
                )}
              </div>
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img
                src={`data:image/jpeg;base64,${displayedFrame.image_b64}`}
                alt="Live Chromium viewport frame"
                className="mx-auto max-h-[540px] w-auto object-contain"
              />
            </div>
          ) : (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/40 p-6 text-center text-xs text-slate-600 dark:text-slate-400 space-y-2">
              <p>
                {browserViewMode === "off"
                  ? "Visual Chromium monitoring is currently Off (headless only)."
                  : isRunning
                  ? "Waiting for Playwright browser stage to emit the first Chromium viewport..."
                  : "No Chromium visual frame captured for this scan."}
              </p>
              <p>
                You can enable{" "}
                <span className="font-semibold text-slate-800 dark:text-slate-200">Option 1: Live Visual Stream (CDP)</span>{" "}
                or{" "}
                <span className="font-semibold text-slate-800 dark:text-slate-200">Option 2: Interactive noVNC</span>{" "}
                in{" "}
                <Link href="/settings" className="font-semibold text-accent underline underline-offset-2">
                  AI &amp; Settings
                </Link>
                .
              </p>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
