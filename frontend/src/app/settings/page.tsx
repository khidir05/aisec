"use client";

import { useEffect, useState } from "react";
import { api, getAdminToken, setAdminToken } from "@/lib/api";
import type { ProjectCredentialItem, ProjectItem, ReportFormat } from "@/lib/types";

export default function SettingsPage() {
  const [aiBaseUrl, setAiBaseUrl] = useState("http://host.docker.internal:11434/v1");
  const [aiApiKey, setAiApiKey] = useState("");
  const [hasApiKey, setHasApiKey] = useState(false);
  const [aiModel, setAiModel] = useState("llama3.1");
  const [defaultLanguage, setDefaultLanguage] = useState("id");
  const [defaultFormat, setDefaultFormat] = useState<ReportFormat>("markdown");
  const [adminToken, setAdminTokenInput] = useState("");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<{ ok: boolean; detail: string } | null>(null);
  const [projects, setProjects] = useState<ProjectItem[]>([]);
  const [credsByProject, setCredsByProject] = useState<Record<string, ProjectCredentialItem[]>>({});
  const [proxyStatus, setProxyStatus] = useState<{ online: boolean; proxy_port: number } | null>(null);
  const [proxyMsg, setProxyMsg] = useState<string | null>(null);

  const loadData = async () => {
    try {
      const s = await api.getSettings();
      setAiBaseUrl(s.ai_base_url);
      setHasApiKey(s.has_api_key);
      setAiModel(s.ai_model);
      setDefaultLanguage(s.default_language);
      setDefaultFormat(s.default_format);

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
    } catch {
      // ignore initial error if backend offline
    }
  };

  useEffect(() => {
    setAdminTokenInput(getAdminToken());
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
      });
      setHasApiKey(updated.has_api_key);
      setAiApiKey("");
      setStatusMsg("Settings saved.");
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Failed to save settings");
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
    await api.deleteCredential(credId);
    await loadData();
  };

  return (
    <div className="space-y-6">
      <div className="border-b border-slate-200 dark:border-slate-800 pb-4">
        <h1 className="text-2xl font-bold text-slate-900 dark:text-slate-100">AI Endpoint & Saved Credentials</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Configure an external Cloud AI endpoint or local AI API (Ollama / LM Studio / vLLM) and manage Persistent Crucial Keys.
        </p>
      </div>

      <form
        onSubmit={handleSave}
        className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4"
      >
        <h2 className="text-base font-bold">Default AI Endpoint Configuration</h2>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <label className="block text-xs font-medium">
            Base URL (OpenAI-compatible)
            <input
              type="text"
              value={aiBaseUrl}
              onChange={(e) => setAiBaseUrl(e.target.value)}
              placeholder="http://host.docker.internal:11434/v1"
              className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
            />
          </label>
          <label className="block text-xs font-medium">
            Model Name
            <input
              type="text"
              value={aiModel}
              onChange={(e) => setAiModel(e.target.value)}
              className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
            />
          </label>
          <label className="block text-xs font-medium">
            API Key {hasApiKey ? "(Stored encrypted; enter new value to replace)" : "(Optional for local endpoint)"}
            <input
              type="password"
              value={aiApiKey}
              onChange={(e) => setAiApiKey(e.target.value)}
              className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
            />
          </label>
          <div className="grid grid-cols-2 gap-3">
            <label className="block text-xs font-medium">
              Default Language
              <select
                value={defaultLanguage}
                onChange={(e) => setDefaultLanguage(e.target.value)}
                className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
              >
                <option value="id">Bahasa Indonesia</option>
                <option value="en">English</option>
              </select>
            </label>
            <label className="block text-xs font-medium">
              Default Format
              <select
                value={defaultFormat}
                onChange={(e) => setDefaultFormat(e.target.value as ReportFormat)}
                className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
              >
                <option value="markdown">Markdown (.md)</option>
                <option value="pdf">PDF (.pdf)</option>
                <option value="docx">Word (.docx)</option>
              </select>
            </label>
          </div>
        </div>

        <label className="block text-xs font-medium">
          Optional Backend Admin Token (only if AISEC_ADMIN_TOKEN is set on server)
          <input
            type="password"
            value={adminToken}
            onChange={(e) => setAdminTokenInput(e.target.value)}
            placeholder="Leave empty for local single-user mode"
            className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
          />
        </label>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="submit"
            className="min-h-[40px] rounded bg-accent px-4 py-2 text-sm font-semibold text-white hover:bg-accent-hover"
          >
            Save Settings
          </button>
          <button
            type="button"
            onClick={handleTestAi}
            className="min-h-[40px] rounded border border-slate-300 dark:border-slate-700 px-4 py-2 text-sm font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            Test AI Endpoint
          </button>
          {statusMsg && <span className="text-xs font-medium text-emerald-700 dark:text-emerald-300">{statusMsg}</span>}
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
        <h2 className="text-base font-bold">Saved Persistent Crucial Keys (AES-256-GCM Encrypted)</h2>
        {projects.length === 0 ? (
          <p className="text-sm text-slate-600 dark:text-slate-400">No projects with saved credentials yet.</p>
        ) : (
          <div className="space-y-3">
            {projects.map((p) => {
              const creds = credsByProject[p.id] || [];
              return (
                <div key={p.id} className="rounded border border-slate-200 dark:border-slate-800 p-3">
                  <div className="flex items-center justify-between">
                    <div className="font-semibold text-sm">{p.name}</div>
                    <div className="font-mono text-xs text-slate-500">{p.target_url}</div>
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
