"use client";

import { useState } from "react";
import { api } from "@/lib/api";
import type { PretestReportConfig, ReportDocumentItem, ReportFormat } from "@/lib/types";

interface ReportExporterProps {
  scanId: string;
  pretestConfig: PretestReportConfig;
  documents: ReportDocumentItem[];
  onExported: (doc: ReportDocumentItem) => void;
}

export function ReportExporter({ scanId, pretestConfig, documents, onExported }: ReportExporterProps) {
  const [format, setFormat] = useState<ReportFormat>(pretestConfig?.format || "markdown");
  const [language, setLanguage] = useState<string>(pretestConfig?.language || "id");
  const [baseUrl, setBaseUrl] = useState<string>(pretestConfig?.ai?.base_url || "http://host.docker.internal:11434/v1");
  const [apiKey, setApiKey] = useState<string>(pretestConfig?.ai?.api_key || "");
  const [model, setModel] = useState<string>(pretestConfig?.ai?.model || "llama3.1");
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeDoc, setActiveDoc] = useState<ReportDocumentItem | null>(documents[0] || null);

  const handleGenerate = async () => {
    setExporting(true);
    setError(null);
    try {
      const doc = await api.exportDocument(scanId, {
        format,
        language,
        sections: pretestConfig?.sections,
        ai: {
          base_url: baseUrl,
          api_key: apiKey,
          model,
          temperature: pretestConfig?.ai?.temperature ?? 0.2,
        },
      });
      setActiveDoc(doc);
      onExported(doc);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to export document");
    } finally {
      setExporting(false);
    }
  };

  return (
    <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
            Export Reporting Into Document (AI Endpoint)
          </h2>
          <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
            Generates a structured security & performance report strictly grounded in verified findings.
          </p>
        </div>

        <button
          type="button"
          disabled={exporting}
          onClick={handleGenerate}
          className="min-h-[42px] rounded bg-accent px-4 py-2 text-sm font-semibold text-white hover:bg-accent-hover disabled:opacity-50"
        >
          {exporting ? "Generating Document..." : "Generate Report Document"}
        </button>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
          Format
          <select
            value={format}
            onChange={(e) => setFormat(e.target.value as ReportFormat)}
            className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
          >
            <option value="markdown">Markdown (.md)</option>
            <option value="pdf">PDF (.pdf)</option>
            <option value="docx">Word (.docx)</option>
          </select>
        </label>

        <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
          Language
          <select
            value={language}
            onChange={(e) => setLanguage(e.target.value)}
            className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
          >
            <option value="id">Bahasa Indonesia</option>
            <option value="en">English</option>
          </select>
        </label>

        <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
          AI Endpoint URL
          <input
            type="text"
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
            className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
          />
        </label>

        <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
          AI Model
          <input
            type="text"
            value={model}
            onChange={(e) => setModel(e.target.value)}
            className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
          />
        </label>

        <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
          API Key (optional for local)
          <input
            type="password"
            value={apiKey}
            onChange={(e) => setApiKey(e.target.value)}
            placeholder="Uses saved key if blank"
            className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
          />
        </label>
      </div>

      {error && (
        <div className="mt-3 rounded border border-red-300 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-900 dark:bg-red-950/40 dark:text-red-200">
          {error}
        </div>
      )}

      {documents.length > 0 && (
        <div className="mt-4 flex flex-wrap items-center gap-2">
          {documents.map((d) => (
            <div key={d.id} className="flex items-center gap-1 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-2.5 py-1.5 text-xs">
              <button
                type="button"
                onClick={() => setActiveDoc(d)}
                className="font-mono font-medium text-slate-800 dark:text-slate-200 hover:underline"
              >
                {d.format.toUpperCase()} ({d.language})
              </button>
              <a
                href={api.downloadUrl(scanId, d.id)}
                className="ml-2 rounded bg-accent px-2 py-0.5 text-[11px] font-semibold text-white hover:bg-accent-hover"
              >
                Download
              </a>
            </div>
          ))}
        </div>
      )}

      {activeDoc && (
        <div className="mt-4 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-4">
          <div className="mb-2 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>
              Preview ({activeDoc.format.toUpperCase()} | Endpoint: {activeDoc.ai_endpoint})
            </span>
            <a
              href={api.downloadUrl(scanId, activeDoc.id)}
              className="font-semibold text-accent hover:underline"
            >
              Download {activeDoc.format.toUpperCase()}
            </a>
          </div>
          <pre className="max-h-96 overflow-auto whitespace-pre-wrap font-mono text-xs text-slate-800 dark:text-slate-200">
            {activeDoc.content_markdown}
          </pre>
        </div>
      )}
    </section>
  );
}
