"use client";

import { useEffect, useState } from "react";
import { api, getAdminToken, setAdminToken } from "@/lib/api";
import { LocalAiTerminal } from "@/components/LocalAiTerminal";
import type { LocalAiStatusData, NovncCapabilitiesData, ProjectCredentialItem, ProjectItem, ReportFormat, SystemResourcesData } from "@/lib/types";

export default function SettingsPage() {
  const [aiBaseUrl, setAiBaseUrl] = useState("http://host.docker.internal:11434/v1");
  const [aiApiKey, setAiApiKey] = useState("");
  const [hasApiKey, setHasApiKey] = useState(false);
  const [aiModel, setAiModel] = useState("llama3.1");
  const [defaultLanguage, setDefaultLanguage] = useState("en");
  const [defaultFormat, setDefaultFormat] = useState<ReportFormat>("markdown");
  const [redactSensitiveData, setRedactSensitiveData] = useState(true);
  const [maxCpuPercent, setMaxCpuPercent] = useState(90);
  const [gpuMode, setGpuMode] = useState<"auto" | "gpu" | "cpu">("auto");
  const [browserViewMode, setBrowserViewMode] = useState<"off" | "screencast" | "novnc">("off");
  const [novncCaps, setNovncCaps] = useState<NovncCapabilitiesData | null>(null);
  const [novncMsg, setNovncMsg] = useState<string | null>(null);
  const [sysResources, setSysResources] = useState<SystemResourcesData | null>(null);
  const [localAiStatus, setLocalAiStatus] = useState<LocalAiStatusData | null>(null);
  const [localAiBusy, setLocalAiBusy] = useState(false);
  const [localAiNotice, setLocalAiNotice] = useState<string | null>(null);
  const [showTerminal, setShowTerminal] = useState(false);
  const [showApiForm, setShowApiForm] = useState(false);
  const [adminToken, setAdminTokenInput] = useState("");
  const [loadingSettings, setLoadingSettings] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [testResult, setTestResult] = useState<{ ok: boolean; detail: string } | null>(null);
  const [projects, setProjects] = useState<ProjectItem[]>([]);
  const [credsByProject, setCredsByProject] = useState<Record<string, ProjectCredentialItem[]>>({});
  const [proxyStatus, setProxyStatus] = useState<{ online: boolean; proxy_port: number } | null>(null);
  const [proxyMsg, setProxyMsg] = useState<string | null>(null);
  const [credBusy, setCredBusy] = useState(false);
  const [credMsg, setCredMsg] = useState<string | null>(null);

  const loadData = async () => {
    setLoadingSettings(true);
    setLoadError(null);
    try {
      const s = await api.getSettings();
      setAiBaseUrl(s.ai_base_url);
      setHasApiKey(s.has_api_key);
      setAiModel(s.ai_model);
      setDefaultLanguage(s.default_language);
      setDefaultFormat(s.default_format);
      setRedactSensitiveData(s.redact_sensitive_data ?? true);
      setMaxCpuPercent(s.max_cpu_percent ?? 90);
      setGpuMode(s.gpu_mode || "auto");
      setBrowserViewMode(s.browser_view_mode || "off");

      try {
        const res = await api.getSystemResources();
        setSysResources(res);
      } catch {
        setSysResources(null);
      }

      try {
        setNovncCaps(await api.getNovncStatus());
      } catch {
        setNovncCaps(null);
      }

      try {
        const localRes = await api.getLocalAiStatus(s.ai_base_url);
        setLocalAiStatus(localRes);
      } catch {
        setLocalAiStatus(null);
      }

      const px = await api.getProxyStatus();
      setProxyStatus({ online: px.online, proxy_port: px.proxy_port });

      const projs = await api.listProjects();
      setProjects(projs);
      const map: Record<string, ProjectCredentialItem[]> = {};
      await Promise.all(
        projs.map(async (p) => {
          map[p.id] = await api.listProjectCredentials(p.id);
        })
      );
      setCredsByProject(map);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : "Failed to load settings from backend.");
    } finally {
      setLoadingSettings(false);
    }
  };

  useEffect(() => {
    setAdminTokenInput(getAdminToken());
    if (typeof window !== "undefined") {
      const params = new URLSearchParams(window.location.search);
      if (params.get("no_listed") === "1" || params.get("terminal") === "1") {
        setShowTerminal(true);
      }
    }
    loadData();
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatusMsg(null);
    setAdminToken(adminToken);
    try {
      const updated = await api.updateSettings({
        ai_base_url: aiBaseUrl,
        ai_api_key: aiApiKey || undefined,
        ai_model: aiModel,
        default_language: defaultLanguage,
        default_format: defaultFormat,
        redact_sensitive_data: redactSensitiveData,
        max_cpu_percent: maxCpuPercent,
        gpu_mode: gpuMode,
        browser_view_mode: browserViewMode,
      });
      setHasApiKey(updated.has_api_key);
      setRedactSensitiveData(updated.redact_sensitive_data ?? true);
      setMaxCpuPercent(updated.max_cpu_percent ?? 90);
      setGpuMode(updated.gpu_mode || "auto");
      setBrowserViewMode(updated.browser_view_mode || "off");
      setAiApiKey("");
      try {
        const res = await api.getSystemResources();
        setSysResources(res);
      } catch {
        // Keep previous hardware snapshot if metrics endpoint is temporarily unreachable.
      }
      setStatusMsg({ ok: true, text: "Settings saved." });
    } catch (err) {
      setStatusMsg({ ok: false, text: err instanceof Error ? err.message : "Failed to save settings" });
    }
  };

  const handleTestAi = async () => {
    setTestResult(null);
    try {
      const res = await api.testAiConnection({
        base_url: aiBaseUrl,
        api_key: aiApiKey,
        model: aiModel,
        temperature: 0.2,
      });
      setTestResult(res);
    } catch (err) {
      setTestResult({ ok: false, detail: err instanceof Error ? err.message : "Test failed" });
    }
  };

  const handleDeleteCred = async (credId: string) => {
    setCredMsg(null);
    setCredBusy(true);
    try {
      await api.deleteCredential(credId);
      await loadData();
    } catch (err) {
      setCredMsg(err instanceof Error ? err.message : "Failed to delete credential");
    } finally {
      setCredBusy(false);
    }
  };

  const handleDeleteProject = async (projectId: string) => {
    setCredMsg(null);
    setCredBusy(true);
    try {
      await api.deleteProject(projectId);
      await loadData();
    } catch (err) {
      setCredMsg(err instanceof Error ? err.message : "Failed to remove project");
    } finally {
      setCredBusy(false);
    }
  };

  const handleClearAllProjects = async () => {
    setCredMsg(null);
    setCredBusy(true);
    try {
      const res = await api.clearProjects();
      setCredMsg(`Cleared ${res.deleted_projects} project(s) and ${res.deleted_credentials} credential(s).`);
      await loadData();
    } catch (err) {
      setCredMsg(err instanceof Error ? err.message : "Failed to clear projects and credentials");
    } finally {
      setCredBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="border-b border-slate-200 dark:border-slate-800 pb-4">
        <h1 className="text-2xl font-bold text-slate-900 dark:text-slate-100">AI Endpoint &amp; Output Settings</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Configure your AI endpoint, sensitive data redaction policy, and Persistent Crucial Keys.
        </p>
      </div>

      {loadingSettings && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 py-3 text-xs text-slate-600 dark:text-slate-300">
          Loading settings...
        </div>
      )}

      {loadError && (
        <div className="rounded-lg border border-red-300 dark:border-red-900 bg-red-50 dark:bg-red-950/40 px-4 py-3 text-xs text-red-800 dark:text-red-200">
          {loadError}
        </div>
      )}

      <form
        onSubmit={handleSave}
        className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-base font-bold">Available AI &amp; Configuration</h2>
          <button
            type="button"
            disabled={localAiBusy}
            onClick={async () => {
              setLocalAiBusy(true);
              setLocalAiNotice(null);
              try {
                setLocalAiStatus(await api.getLocalAiStatus(aiBaseUrl));
              } catch (err) {
                setLocalAiNotice(err instanceof Error ? err.message : "Failed to refresh available AI list.");
              } finally {
                setLocalAiBusy(false);
              }
            }}
            className="rounded border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
          >
            {localAiBusy ? "Checking..." : "Refresh AI List"}
          </button>
        </div>

        {(() => {
          const detectedModels = localAiStatus?.installed_models ?? [];
          const hasConfiguredApi = Boolean(
            hasApiKey ||
              (aiBaseUrl.trim() &&
                !aiBaseUrl.includes("11434") &&
                !aiBaseUrl.includes("ollama"))
          );

          return (
            <div className="space-y-4">
              {/* 1. Available AI List */}
              <div className="rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 p-3.5 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-semibold text-slate-900 dark:text-slate-100">
                    Available AI
                  </span>
                  {localAiStatus?.ollama.running && (
                    <span className="rounded bg-emerald-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200">
                      Ollama v{localAiStatus.ollama.version || "ready"} ({detectedModels.length} model(s))
                    </span>
                  )}
                </div>

                {detectedModels.length === 0 && !hasConfiguredApi ? (
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    No available AI detected yet. Use Open Terminal to add your local AI or Enter API below.
                  </p>
                ) : (
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                    {detectedModels.map((m) => {
                      const isActive = aiModel.trim().toLowerCase() === m.name.toLowerCase();
                      return (
                        <button
                          key={m.name}
                          type="button"
                          onClick={() => {
                            setAiModel(m.name);
                            if (localAiStatus?.ollama.openai_base_url) {
                              setAiBaseUrl(localAiStatus.ollama.openai_base_url);
                            }
                          }}
                          className={`flex items-center justify-between gap-2 rounded border p-2.5 text-left text-xs transition-colors ${
                            isActive
                              ? "border-red-600 bg-red-50/70 dark:border-red-700 dark:bg-red-950/30"
                              : "border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:border-slate-300 dark:hover:border-slate-700"
                          }`}
                        >
                          <div className="min-w-0">
                            <div className="truncate font-mono font-semibold text-slate-900 dark:text-slate-100">
                              {m.name}
                            </div>
                            <div className="truncate text-[11px] text-slate-500">
                              {m.size_label && m.size_label !== "0 B" ? m.size_label : "Local Endpoint"}
                            </div>
                          </div>
                          <span
                            className={`shrink-0 rounded px-2 py-0.5 font-mono text-[10px] font-semibold ${
                              isActive
                                ? "bg-accent text-white"
                                : "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200"
                            }`}
                          >
                            {isActive ? "Active" : "Select"}
                          </span>
                        </button>
                      );
                    })}

                    {hasConfiguredApi && (
                      <button
                        type="button"
                        onClick={() => setShowApiForm(true)}
                        className="flex items-center justify-between gap-2 rounded border border-red-600 bg-red-50/70 p-2.5 text-left text-xs dark:border-red-700 dark:bg-red-950/30"
                      >
                        <div className="min-w-0">
                          <div className="truncate font-mono font-semibold text-slate-900 dark:text-slate-100">
                            API: {aiModel || "Configured Model"}
                          </div>
                          <div className="truncate text-[11px] text-slate-500">{aiBaseUrl}</div>
                        </div>
                        <span className="shrink-0 rounded bg-accent px-2 py-0.5 font-mono text-[10px] font-semibold text-white">
                          Configured
                        </span>
                      </button>
                    )}
                  </div>
                )}
              </div>

              {/* 2. Always-Visible Options: Open Terminal (Add Your AI) & Enter API */}
              <div className="flex flex-wrap items-center gap-2.5">
                <button
                  type="button"
                  onClick={() => setShowTerminal((prev) => !prev)}
                  className={`min-h-[40px] rounded border px-3.5 py-2 text-xs font-semibold transition-colors ${
                    showTerminal
                      ? "border-red-700 bg-accent text-white hover:bg-accent-hover"
                      : "border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 hover:bg-slate-100 dark:hover:bg-slate-800"
                  }`}
                >
                  Open Terminal (Add Your AI)
                </button>
                <button
                  type="button"
                  onClick={() => setShowApiForm((prev) => !prev)}
                  className={`min-h-[40px] rounded border px-3.5 py-2 text-xs font-semibold transition-colors ${
                    showApiForm
                      ? "border-red-700 bg-accent text-white hover:bg-accent-hover"
                      : "border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 hover:bg-slate-100 dark:hover:bg-slate-800"
                  }`}
                >
                  Enter API
                </button>
              </div>

              {showTerminal && (
                <LocalAiTerminal
                  onClose={() => setShowTerminal(false)}
                  onAiChanged={async () => {
                    try {
                      const res = await api.getLocalAiStatus(aiBaseUrl);
                      setLocalAiStatus(res);
                      if (res.ollama.running && res.ollama.openai_base_url) {
                        setAiBaseUrl(res.ollama.openai_base_url);
                      }
                    } catch {}
                  }}
                />
              )}

              {showApiForm && (
                <div className="space-y-3 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 p-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                      API Endpoint Configuration
                    </span>
                    <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                      {[
                        { label: "OpenAI", url: "https://api.openai.com/v1", model: "gpt-4o-mini" },
                        { label: "Google Gemini", url: "https://generativelanguage.googleapis.com/v1beta/openai", model: "gemini-2.5-flash" },
                        { label: "Ollama (:11434)", url: "http://host.docker.internal:11434/v1", model: "qwen2.5:7b" },
                        { label: "LM Studio (:1234)", url: "http://host.docker.internal:1234/v1", model: "local-model" },
                      ].map((preset) => (
                        <button
                          key={preset.url}
                          type="button"
                          onClick={() => {
                            setAiBaseUrl(preset.url);
                            setAiModel(preset.model);
                          }}
                          className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-0.5 hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          {preset.label}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                    <label className="block text-xs font-medium">
                      API Base URL
                      <input
                        type="text"
                        value={aiBaseUrl}
                        onChange={(e) => setAiBaseUrl(e.target.value)}
                        placeholder="https://api.openai.com/v1"
                        className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
                      />
                    </label>
                    <label className="block text-xs font-medium">
                      API Key {hasApiKey ? "(Stored encrypted)" : "(Optional for local)"}
                      <input
                        type="password"
                        value={aiApiKey}
                        onChange={(e) => setAiApiKey(e.target.value)}
                        placeholder="sk-..."
                        className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
                      />
                    </label>
                    <label className="block text-xs font-medium">
                      Model Name
                      <input
                        type="text"
                        value={aiModel}
                        onChange={(e) => setAiModel(e.target.value)}
                        placeholder="gpt-4o-mini"
                        className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
                      />
                    </label>
                  </div>
                </div>
              )}

              {/* Output Language & Document Format */}
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <label className="block text-xs font-medium">
                  Default Language
                  <select
                    value={defaultLanguage}
                    onChange={(e) => setDefaultLanguage(e.target.value)}
                    className="mt-1 w-full min-h-[40px] rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                  >
                    <option value="id">Indonesian</option>
                    <option value="en">English</option>
                  </select>
                </label>
                <label className="block text-xs font-medium">
                  Default Format
                  <select
                    value={defaultFormat}
                    onChange={(e) => setDefaultFormat(e.target.value as ReportFormat)}
                    className="mt-1 w-full min-h-[40px] rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                  >
                    <option value="markdown">Markdown (.md)</option>
                    <option value="pdf">PDF (.pdf)</option>
                    <option value="docx">Word (.docx)</option>
                  </select>
                </label>
              </div>

              {localAiNotice && (
                <div className="rounded border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/40 px-2.5 py-1.5 text-[11px] text-amber-900 dark:text-amber-200">
                  {localAiNotice}
                </div>
              )}
            </div>
          );
        })()}

        <label className="block text-xs font-medium">
          Backend Admin Token (AISEC_ADMIN_TOKEN, stored in this browser)
          <input
            type="password"
            value={adminToken}
            onChange={(e) => setAdminTokenInput(e.target.value)}
            placeholder="Leave empty only if AISEC_ALLOW_UNAUTHENTICATED=true"
            className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
          />
        </label>

        <fieldset className="rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 p-4 space-y-3">
          <legend className="px-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
            Sensitive Data Display Policy (Redaction)
          </legend>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label className="flex min-h-[44px] cursor-pointer items-start gap-2.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 p-3 text-xs">
              <input
                type="radio"
                name="redact_sensitive_data"
                checked={redactSensitiveData === true}
                onChange={() => setRedactSensitiveData(true)}
                className="mt-0.5 h-4 w-4 accent-red-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600"
              />
              <span>
                <span className="block font-semibold text-slate-900 dark:text-slate-100">
                  Mask with <span className="font-mono">***REDACTED***</span> (Default)
                </span>
                <span className="mt-0.5 block text-slate-600 dark:text-slate-400">
                  Hide Authorization, Cookie, tokens, and Crucial Keys in logs, traces, findings, exports, and Repeater.
                </span>
              </span>
            </label>
            <label className="flex min-h-[44px] cursor-pointer items-start gap-2.5 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 p-3 text-xs">
              <input
                type="radio"
                name="redact_sensitive_data"
                checked={redactSensitiveData === false}
                onChange={() => setRedactSensitiveData(false)}
                className="mt-0.5 h-4 w-4 accent-red-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600"
              />
              <span>
                <span className="block font-semibold text-slate-900 dark:text-slate-100">
                  Show Raw Unredacted Results
                </span>
                <span className="mt-0.5 block text-slate-600 dark:text-slate-400">
                  Display full headers, cookies, tokens, and raw responses without <span className="font-mono">***REDACTED***</span> masking.
                </span>
              </span>
            </label>
          </div>
          {!redactSensitiveData && (
            <div className="rounded border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/40 px-3 py-2 text-xs text-amber-900 dark:text-amber-200">
              Unredacted mode is selected: new scans, Repeater responses, and exported reports will show raw tokens and headers. Previously saved scan records keep their original masking.
            </div>
          )}
        </fieldset>

        <fieldset className="rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 p-4 space-y-3">
          <legend className="px-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
            Processor Guardrail &amp; GPU Acceleration
          </legend>
          {sysResources && (
            <div className="flex flex-wrap gap-2 text-xs">
              <span className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1">
                CPU Cores: <span className="font-mono font-semibold">{sysResources.cpu_count}</span> (Worker Cap: <span className="font-mono font-semibold">{sysResources.worker_cap}</span>)
              </span>
              <span className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1">
                Live CPU Load: <span className="font-mono font-semibold">{sysResources.cpu_usage_percent}%</span> / Cap <span className="font-mono font-semibold">{sysResources.max_cpu_percent}%</span>
              </span>
              <span className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1">
                Detected GPU:{" "}
                <span className="font-semibold">
                  {sysResources.gpu.available
                    ? `${sysResources.gpu.vendor.toUpperCase()} (${sysResources.gpu.device_name})`
                    : "None (CPU Fallback Active)"}
                </span>
              </span>
            </div>
          )}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <label className="block space-y-1">
              <span className="text-xs font-medium">Max CPU Usage Cap (%)</span>
              <input
                type="number"
                min={25}
                max={100}
                value={maxCpuPercent}
                onChange={(e) => {
                  const n = Number(e.target.value);
                  if (!Number.isNaN(n)) setMaxCpuPercent(Math.max(25, Math.min(100, Math.round(n))));
                }}
                className="w-full min-h-[44px] rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600"
              />
              <span className="block text-xs text-slate-600 dark:text-slate-400">
                Paces ZAP threads, crawler concurrency, SQLMap, and k6 workers to hold host CPU load around or below 90% instead of spiking to 100%.
              </span>
            </label>
            <label className="block space-y-1">
              <span className="text-xs font-medium">GPU Hardware Acceleration</span>
              <select
                value={gpuMode}
                onChange={(e) => setGpuMode(e.target.value as "auto" | "gpu" | "cpu")}
                className="w-full min-h-[44px] rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600"
              >
                <option value="auto">Auto Detect (Intel Iris / NVIDIA / AMD)</option>
                <option value="gpu">Prefer GPU Hardware Acceleration</option>
                <option value="cpu">Force CPU Software Rendering</option>
              </select>
              <span className="block text-xs text-slate-600 dark:text-slate-400">
                Offloads Chromium browser rendering, WebGL, and compositing to Intel Iris, NVIDIA, or AMD GPUs with automatic CPU fallback if unavailable.
              </span>
            </label>
          </div>
        </fieldset>

        <fieldset className="rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 p-4 space-y-3">
          <legend className="px-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
            Visual Browser Monitor (Chromium)
          </legend>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <label className="block space-y-1">
              <span className="text-xs font-medium">Chromium Visual Mode</span>
              <select
                aria-label="Chromium Visual Mode"
                value={browserViewMode}
                onChange={(e) => setBrowserViewMode(e.target.value as "off" | "screencast" | "novnc")}
                className="w-full min-h-[44px] rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600"
              >
                <option value="off">Off (Headless Only - Fastest, 0 Extra Overhead)</option>
                <option value="screencast">Option 1: Live Visual Stream (Lightweight CDP Viewport)</option>
                <option value="novnc">Option 2: Interactive Chromium (noVNC Remote Desktop)</option>
              </select>
              <span className="block text-xs text-slate-600 dark:text-slate-400">
                Choose whether Playwright runs hidden or streams live Chromium visuals into the Live Browser tab during scans.
              </span>
            </label>

            <div className="flex flex-col justify-center space-y-2 rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3 text-xs">
              {browserViewMode === "off" && (
                <span className="text-slate-600 dark:text-slate-400">
                  Headless mode active: fastest execution with zero extra bandwidth or packages.
                </span>
              )}
              {browserViewMode === "screencast" && (
                <>
                  <div className="flex items-center gap-2">
                    <span className="rounded bg-emerald-100 px-2 py-0.5 font-mono font-semibold text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200">
                      Built-in Ready
                    </span>
                    <span className="font-semibold text-slate-800 dark:text-slate-200">0 Extra Packages</span>
                  </div>
                  <p className="text-slate-600 dark:text-slate-400">
                    Streams compressed live browser frames (~2 FPS) over WebSocket to the Live Browser tab in scan details.
                  </p>
                </>
              )}
              {browserViewMode === "novnc" && (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-slate-800 dark:text-slate-200">
                      Interactive noVNC Status:{" "}
                      {novncCaps?.installed ? (
                        <span className="rounded bg-emerald-100 px-2 py-0.5 font-mono text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200">
                          Installed
                        </span>
                      ) : novncCaps?.supports_native_desktop ? (
                        <span className="rounded bg-emerald-100 px-2 py-0.5 font-mono text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200">
                          Native Desktop GUI
                        </span>
                      ) : (
                        <span className="rounded bg-amber-100 px-2 py-0.5 font-mono text-amber-800 dark:bg-amber-950 dark:text-amber-200">
                          Not Installed (~50 MB Optional)
                        </span>
                      )}
                    </span>

                    {novncCaps && !novncCaps.installed && !novncCaps.supports_native_desktop && (
                      <button
                        type="button"
                        disabled={Boolean(novncCaps.install_state?.active)}
                        onClick={async () => {
                          setNovncMsg(null);
                          try {
                            const res = await api.installNovnc();
                            setNovncMsg(res.detail || `noVNC install status: ${res.action}. Refreshing...`);
                            setTimeout(async () => {
                              try {
                                setNovncCaps(await api.getNovncStatus());
                              } catch {}
                            }, 2000);
                          } catch (err) {
                            setNovncMsg(err instanceof Error ? err.message : "Failed to install noVNC.");
                          }
                        }}
                        className="rounded bg-accent px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-accent-hover disabled:opacity-50"
                      >
                        {novncCaps.install_state?.active ? "Installing..." : "Install Interactive noVNC"}
                      </button>
                    )}
                  </div>
                  <p className="text-slate-600 dark:text-slate-400">
                    Launches a clickable virtual Chromium desktop (Xvfb + x11vnc + noVNC) only when chosen here, keeping initial install slim.
                  </p>
                  {novncMsg && (
                    <div className="rounded border border-amber-300 bg-amber-50 px-2 py-1 text-[11px] text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200">
                      {novncMsg}
                    </div>
                  )}
                </>
              )}
            </div>
          </div>
        </fieldset>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="submit"
            className="min-h-[44px] rounded bg-accent px-4 py-2 text-sm font-semibold text-white hover:bg-accent-hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2"
          >
            Save Settings
          </button>
          <button
            type="button"
            onClick={handleTestAi}
            className="min-h-[44px] rounded border border-slate-300 dark:border-slate-700 px-4 py-2 text-sm font-medium hover:bg-slate-100 dark:hover:bg-slate-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2"
          >
            Test AI Endpoint
          </button>
          {statusMsg && (
            <span
              className={`text-xs font-medium ${
                statusMsg.ok ? "text-emerald-700 dark:text-emerald-300" : "text-red-700 dark:text-red-300"
              }`}
            >
              {statusMsg.text}
            </span>
          )}
        </div>

        {testResult && (
          <div
            className={`rounded border px-3 py-2 text-xs ${
              testResult.ok
                ? "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950/30 dark:text-emerald-200"
                : "border-red-300 bg-red-50 text-red-800 dark:border-red-900 dark:bg-red-950/30 dark:text-red-200"
            }`}
          >
            {testResult.ok ? "Success: " : "Failed: "}
            {testResult.detail}
          </div>
        )}
      </form>

      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-bold">Rust Intercepting Proxy (aisec-proxy)</h2>
            <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">
              Configure your browser or API client proxy to{" "}
              <span className="font-mono">127.0.0.1:{proxyStatus?.proxy_port ?? 17488}</span> to capture live traffic directly into Phase 1 Site Map.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <span
              className={`rounded px-2.5 py-1 font-mono text-xs font-semibold ${
                proxyStatus?.online
                  ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200"
                  : "bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300"
              }`}
            >
              {proxyStatus?.online ? `ONLINE (:${proxyStatus?.proxy_port ?? 17488})` : "OFFLINE"}
            </span>
            <button
              type="button"
              onClick={async () => {
                setProxyMsg(null);
                try {
                  await api.clearProxyTraffic();
                  setProxyMsg("Proxy traffic buffer cleared.");
                } catch (err) {
                  setProxyMsg(err instanceof Error ? err.message : "Proxy unavailable");
                }
              }}
              className="min-h-[36px] rounded border border-slate-300 dark:border-slate-700 px-3 py-1 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              Clear Captured Buffer
            </button>
          </div>
        </div>
        {proxyMsg && <div className="text-xs text-slate-600 dark:text-slate-300">{proxyMsg}</div>}
      </section>

      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-bold">Saved Persistent Crucial Keys (AES-256-GCM Encrypted)</h2>
            <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">
              Manage stored project login keys or remove idle project records and their history.
            </p>
          </div>
          {projects.length > 0 && (
            <button
              type="button"
              disabled={credBusy}
              onClick={handleClearAllProjects}
              className="min-h-[36px] rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:border-red-400 hover:bg-red-50 hover:text-red-800 dark:hover:border-red-800 dark:hover:bg-red-950/40 dark:hover:text-red-200 disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600"
            >
              {credBusy ? "Clearing..." : "Clear All"}
            </button>
          )}
        </div>
        {credMsg && (
          <div className="rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-xs text-slate-700 dark:text-slate-300">
            {credMsg}
          </div>
        )}
        {projects.length === 0 ? (
          <p className="text-sm text-slate-600 dark:text-slate-400">No projects with saved credentials yet.</p>
        ) : (
          <div className="space-y-3">
            {projects.map((p) => {
              const creds = credsByProject[p.id] || [];
              return (
                <div key={p.id} className="rounded border border-slate-200 dark:border-slate-800 p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="font-semibold text-sm">{p.name}</div>
                      <div className="truncate font-mono text-xs text-slate-500">{p.target_url}</div>
                    </div>
                    <button
                      type="button"
                      disabled={credBusy}
                      onClick={() => handleDeleteProject(p.id)}
                      className="min-h-[32px] rounded border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-300 hover:border-red-400 hover:bg-red-50 hover:text-red-800 dark:hover:border-red-800 dark:hover:bg-red-950/40 dark:hover:text-red-200 disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600"
                    >
                      Remove
                    </button>
                  </div>
                  {creds.length === 0 ? (
                    <p className="mt-1 text-xs text-slate-500">No persistent credentials stored.</p>
                  ) : (
                    <ul className="mt-2 space-y-1.5">
                      {creds.map((c) => (
                        <li
                          key={c.id}
                          className="flex items-center justify-between rounded bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-xs"
                        >
                          <span className="font-mono">
                            {c.label} ({c.key_type})
                          </span>
                          <button
                            type="button"
                            onClick={() => handleDeleteCred(c.id)}
                            className="text-red-600 hover:underline dark:text-red-400"
                          >
                            Delete
                          </button>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
