"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { ProjectCredentialItem, ProjectItem, ReportFormat, SecretMode } from "@/lib/types";

const ALL_SECTIONS = [
  { id: "executive_summary", label: "Executive Summary" },
  { id: "scope_and_methodology", label: "Scope & Methodology" },
  { id: "vulnerability_findings", label: "Vulnerability Findings" },
  { id: "performance_metrics", label: "Performance & Load Metrics" },
  { id: "remediation_plan", label: "Remediation Plan" },
];

export default function NewScanPage() {
  const router = useRouter();
  const [projectName, setProjectName] = useState("Local Web App");
  const [targetUrl, setTargetUrl] = useState("http://localhost:17430");
  const [allowedScopesRaw, setAllowedScopesRaw] = useState("");
  const [authConfirmed, setAuthConfirmed] = useState(false);

  // Engines & Limits
  const [enableZap, setEnableZap] = useState(true);
  const [enableAjaxSpider, setEnableAjaxSpider] = useState(true);
  const [enableProxyCapture, setEnableProxyCapture] = useState(true);
  const [enableSqlmap, setEnableSqlmap] = useState(true);
  const [enableK6, setEnableK6] = useState(true);
  const [k6Vus, setK6Vus] = useState(15);
  const [k6Duration, setK6Duration] = useState(15);
  const [sqlmapRisk, setSqlmapRisk] = useState(1);
  const [sqlmapLevel, setSqlmapLevel] = useState(1);
  const [burpImportHar, setBurpImportHar] = useState("");
  const [burpImportXml, setBurpImportXml] = useState("");

  // Crucial Key defaults
  const [defaultSecretMode, setDefaultSecretMode] = useState<SecretMode>("EPHEMERAL");
  const [savedCredentials, setSavedCredentials] = useState<ProjectCredentialItem[]>([]);
  const [reuseCredentialId, setReuseCredentialId] = useState<string>("");

  // Pre-test AI & Report Export Configuration
  const [reportFormat, setReportFormat] = useState<ReportFormat>("markdown");
  const [reportLanguage, setReportLanguage] = useState("id");
  const [sections, setSections] = useState<string[]>(ALL_SECTIONS.map((s) => s.id));
  const [autoExport, setAutoExport] = useState(false);
  const [aiBaseUrl, setAiBaseUrl] = useState("http://host.docker.internal:11434/v1");
  const [aiModel, setAiModel] = useState("llama3.1");
  const [aiApiKey, setAiApiKey] = useState("");

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .getSettings()
      .then((s) => {
        setAiBaseUrl(s.ai_base_url);
        setAiModel(s.ai_model);
        setReportLanguage(s.default_language);
        setReportFormat(s.default_format);
        if (s.default_sections?.length) setSections(s.default_sections);
      })
      .catch(() => {});

    api
      .listProjects()
      .then(async (projects: ProjectItem[]) => {
        const match = projects.find((p) => p.target_url === targetUrl.replace(/\/+$/, ""));
        if (match) {
          const creds = await api.listProjectCredentials(match.id);
          setSavedCredentials(creds);
        } else {
          setSavedCredentials([]);
        }
      })
      .catch(() => {});
  }, [targetUrl]);

  const toggleSection = (id: string) => {
    setSections((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const scopes = allowedScopesRaw
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);

      const created = await api.startScan({
        project_name: projectName.trim(),
        target_url: targetUrl.trim(),
        allowed_scopes: scopes,
        authorization_confirmed: authConfirmed,
        default_secret_mode: defaultSecretMode,
        reuse_credential_id: reuseCredentialId || null,
        scan_config: {
          enable_zap: enableZap,
          enable_ajax_spider: enableAjaxSpider,
          enable_proxy_capture: enableProxyCapture,
          enable_sqlmap: enableSqlmap,
          enable_k6: enableK6,
          k6_vus: k6Vus,
          k6_duration_seconds: k6Duration,
          sqlmap_risk: sqlmapRisk,
          sqlmap_level: sqlmapLevel,
          burp_import_har: burpImportHar.trim() || null,
          burp_import_xml: burpImportXml.trim() || null,
        },
        pretest_report_config: {
          language: reportLanguage,
          format: reportFormat,
          sections: sections.length ? sections : ["executive_summary", "vulnerability_findings"],
          auto_export: autoExport,
          ai: {
            base_url: aiBaseUrl.trim(),
            api_key: aiApiKey.trim(),
            model: aiModel.trim(),
            temperature: 0.2,
          },
        },
      });
      router.push(`/scans/${created.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start testing job");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <form onSubmit={handleSubmit} className="space-y-6">
      <div className="border-b border-slate-200 dark:border-slate-800 pb-4">
        <h1 className="text-2xl font-bold text-slate-900 dark:text-slate-100">Start Testing</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Define authorized target scope, testing limits, Crucial Key handling, and pre-test AI document settings.
        </p>
      </div>

      {/* Section 1: Target & Scope */}
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
        <h2 className="text-base font-bold">1. Target & Scope Authorization</h2>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
            Project Name
            <input
              type="text"
              required
              value={projectName}
              onChange={(e) => setProjectName(e.target.value)}
              className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
            />
          </label>
          <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
            Target URL
            <input
              type="url"
              required
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="http://localhost:17430"
              className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-sm"
            />
          </label>
        </div>

        <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
          Allowed Scope Hosts / Prefixes (comma-separated, defaults to target host if empty)
          <input
            type="text"
            value={allowedScopesRaw}
            onChange={(e) => setAllowedScopesRaw(e.target.value)}
            placeholder="localhost:17430, http://localhost:17430/api"
            className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
          />
        </label>

        <label className="flex items-start gap-2.5 text-sm text-slate-800 dark:text-slate-200">
          <input
            type="checkbox"
            checked={authConfirmed}
            onChange={(e) => setAuthConfirmed(e.target.checked)}
            className="mt-1 h-4 w-4"
          />
          <span>
            I confirm that I own or have explicit authorization to run automated security & load testing against this target.
          </span>
        </label>
      </section>

      {/* Section 2: Engines & Crucial Key Defaults */}
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
        <h2 className="text-base font-bold">2. Engines, Rate Limits & Crucial Key Policy</h2>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-5 text-sm">
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={enableZap} onChange={(e) => setEnableZap(e.target.checked)} />
            Web Discovery & Scanner
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={enableAjaxSpider} onChange={(e) => setEnableAjaxSpider(e.target.checked)} />
            SPA / JS Crawler
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={enableProxyCapture} onChange={(e) => setEnableProxyCapture(e.target.checked)} />
            Live Traffic Proxy (:17488)
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={enableSqlmap} onChange={(e) => setEnableSqlmap(e.target.checked)} />
            SQL Probe (GET data)
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={enableK6} onChange={(e) => setEnableK6(e.target.checked)} />
            Load & Stress Test
          </label>
        </div>

        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
          <label className="block text-xs font-medium">
            Virtual Users (VUs)
            <input
              type="number"
              min={1}
              max={100}
              value={k6Vus}
              onChange={(e) => setK6Vus(Number(e.target.value))}
              className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
            />
          </label>
          <label className="block text-xs font-medium">
            Load Duration (sec)
            <input
              type="number"
              min={5}
              max={120}
              value={k6Duration}
              onChange={(e) => setK6Duration(Number(e.target.value))}
              className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
            />
          </label>
          <label className="block text-xs font-medium">
            Probe Risk (1-3)
            <input
              type="number"
              min={1}
              max={3}
              value={sqlmapRisk}
              onChange={(e) => setSqlmapRisk(Number(e.target.value))}
              className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
            />
          </label>
          <label className="block text-xs font-medium">
            Probe Depth Level (1-5)
            <input
              type="number"
              min={1}
              max={5}
              value={sqlmapLevel}
              onChange={(e) => setSqlmapLevel(Number(e.target.value))}
              className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
            />
          </label>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <label className="block text-xs font-medium">
            Default Crucial Key Mode (when auth wall is detected)
            <select
              value={defaultSecretMode}
              onChange={(e) => setDefaultSecretMode(e.target.value as SecretMode)}
              className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
            >
              <option value="EPHEMERAL">Hapus Langsung (Ephemeral - Never stored to DB)</option>
              <option value="PERSISTENT">Simpan (Persistent AES-256-GCM Encrypted)</option>
            </select>
          </label>

          <label className="block text-xs font-medium">
            Reuse Saved Project Crucial Key (optional)
            <select
              value={reuseCredentialId}
              onChange={(e) => setReuseCredentialId(e.target.value)}
              className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
            >
              <option value="">Prompt me if auth wall detected</option>
              {savedCredentials.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.label} ({c.key_type})
                </option>
              ))}
            </select>
          </label>
        </div>

        <details className="rounded border border-slate-200 dark:border-slate-800 p-3 text-xs">
          <summary className="cursor-pointer font-semibold text-slate-700 dark:text-slate-300">
            Optional: Import Proxy XML or HAR Traffic (Upload File or Paste)
          </summary>
          <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label className="block font-medium">
                Upload HAR File (.har / .json)
                <input
                  type="file"
                  accept=".har,.json,application/json"
                  onChange={async (e) => {
                    const file = e.target.files?.[0];
                    if (file) {
                      setBurpImportHar(await file.text());
                    }
                  }}
                  className="mt-1 block w-full text-xs file:mr-3 file:rounded file:border-0 file:bg-slate-200 dark:file:bg-slate-800 file:px-2.5 file:py-1 file:text-xs file:font-semibold"
                />
              </label>
              <label className="block">
                Or Paste HAR JSON
                <textarea
                  rows={3}
                  value={burpImportHar}
                  onChange={(e) => setBurpImportHar(e.target.value)}
                  className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 p-2 font-mono text-xs"
                />
              </label>
            </div>
            <div className="space-y-1.5">
              <label className="block font-medium">
                Upload Proxy XML File (.xml)
                <input
                  type="file"
                  accept=".xml,text/xml,application/xml"
                  onChange={async (e) => {
                    const file = e.target.files?.[0];
                    if (file) {
                      setBurpImportXml(await file.text());
                    }
                  }}
                  className="mt-1 block w-full text-xs file:mr-3 file:rounded file:border-0 file:bg-slate-200 dark:file:bg-slate-800 file:px-2.5 file:py-1 file:text-xs file:font-semibold"
                />
              </label>
              <label className="block">
                Or Paste Proxy XML
                <textarea
                  rows={3}
                  value={burpImportXml}
                  onChange={(e) => setBurpImportXml(e.target.value)}
                  className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 p-2 font-mono text-xs"
                />
              </label>
            </div>
          </div>
        </details>
      </section>

      {/* Section 3: Pre-test Report & AI Endpoint Configuration */}
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
        <h2 className="text-base font-bold">3. Pre-Test Document Export & AI Endpoint</h2>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <label className="block text-xs font-medium">
            Document Format
            <select
              value={reportFormat}
              onChange={(e) => setReportFormat(e.target.value as ReportFormat)}
              className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
            >
              <option value="markdown">Markdown (.md)</option>
              <option value="pdf">PDF (.pdf)</option>
              <option value="docx">Word (.docx)</option>
            </select>
          </label>
          <label className="block text-xs font-medium">
            Report Language
            <select
              value={reportLanguage}
              onChange={(e) => setReportLanguage(e.target.value)}
              className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
            >
              <option value="id">Bahasa Indonesia</option>
              <option value="en">English</option>
            </select>
          </label>
          <label className="flex items-center gap-2 pt-5 text-sm">
            <input type="checkbox" checked={autoExport} onChange={(e) => setAutoExport(e.target.checked)} />
            Auto-export document after scan finishes
          </label>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <label className="block text-xs font-medium">
            AI Endpoint Base URL (Cloud or Local)
            <input
              type="text"
              value={aiBaseUrl}
              onChange={(e) => setAiBaseUrl(e.target.value)}
              placeholder="http://host.docker.internal:11434/v1"
              className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
            />
          </label>
          <label className="block text-xs font-medium">
            AI Model Name
            <input
              type="text"
              value={aiModel}
              onChange={(e) => setAiModel(e.target.value)}
              placeholder="llama3.1 / gpt-4o-mini"
              className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
            />
          </label>
          <label className="block text-xs font-medium">
            AI API Key (optional for local)
            <input
              type="password"
              value={aiApiKey}
              onChange={(e) => setAiApiKey(e.target.value)}
              placeholder="Uses global setting if blank"
              className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
            />
          </label>
        </div>

        <div>
          <div className="text-xs font-medium text-slate-700 dark:text-slate-300">Report Sections to Include</div>
          <div className="mt-2 flex flex-wrap gap-3 text-xs">
            {ALL_SECTIONS.map((sec) => (
              <label key={sec.id} className="flex items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={sections.includes(sec.id)}
                  onChange={() => toggleSection(sec.id)}
                />
                {sec.label}
              </label>
            ))}
          </div>
        </div>
      </section>

      {error && (
        <div className="rounded border border-red-300 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900 dark:bg-red-950/40 dark:text-red-200">
          {error}
        </div>
      )}

      <div className="flex justify-end">
        <button
          type="submit"
          disabled={submitting}
          className="min-h-[44px] rounded bg-accent px-6 py-2.5 text-sm font-semibold text-white hover:bg-accent-hover disabled:opacity-50"
        >
          {submitting ? "Starting Phase 1..." : "Start Testing"}
        </button>
      </div>
    </form>
  );
}
