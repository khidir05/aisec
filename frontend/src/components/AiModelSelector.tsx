"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { LocalAiPullState, LocalAiStatusData } from "@/lib/types";

interface AiModelSelectorProps {
  value: string;
  onChange: (modelName: string) => void;
  baseUrl?: string;
  localStatus: LocalAiStatusData | null;
  onStatusRefresh?: () => Promise<void> | void;
  label?: string;
  allowPull?: boolean;
  onOpenNoListed?: () => void;
}

const CUSTOM_OPTION = "__custom__";
const NO_LISTED_OPTION = "__no_listed__";

export function AiModelSelector({
  value,
  onChange,
  baseUrl,
  localStatus,
  onStatusRefresh,
  label = "AI Model",
  allowPull = true,
  onOpenNoListed,
}: AiModelSelectorProps) {
  const installedModels = localStatus?.installed_models ?? [];
  const catalogModels = localStatus?.recommended_models ?? [];

  const installedNamesLower = new Set(installedModels.map((m) => m.name.toLowerCase()));
  const catalogIdsLower = new Set(catalogModels.map((c) => c.id.toLowerCase()));

  const isInInstalled = installedNamesLower.has(value.trim().toLowerCase());
  const isInCatalog = catalogIdsLower.has(value.trim().toLowerCase());
  const [customMode, setCustomMode] = useState(false);
  const [noListedSelected, setNoListedSelected] = useState(false);

  const [pullState, setPullState] = useState<LocalAiPullState | null>(localStatus?.pull_state ?? null);
  const [pullError, setPullError] = useState<string | null>(null);

  useEffect(() => {
    if (localStatus?.pull_state) {
      setPullState(localStatus.pull_state);
    }
  }, [localStatus]);

  useEffect(() => {
    if (!pullState?.active) return;
    const timer = setInterval(async () => {
      try {
        const res = await api.getLocalAiPullStatus();
        setPullState(res.pull_state);
        if (!res.pull_state.active) {
          clearInterval(timer);
          if (res.pull_state.error) {
            setPullError(res.pull_state.error);
          } else {
            await onStatusRefresh?.();
          }
        }
      } catch {
        clearInterval(timer);
      }
    }, 1000);
    return () => clearInterval(timer);
  }, [pullState?.active, onStatusRefresh]);

  const effectiveSelectValue = noListedSelected
    ? NO_LISTED_OPTION
    : customMode || (!isInInstalled && !isInCatalog && value.trim() !== "")
    ? CUSTOM_OPTION
    : value.trim() || "qwen2.5:7b";

  const selectedCatalogItem = catalogModels.find((c) => c.id.toLowerCase() === value.trim().toLowerCase());
  const isSelectedInstalled =
    isInInstalled || Boolean(selectedCatalogItem?.installed) || (value.trim() !== "" && installedNamesLower.has(`${value.trim().toLowerCase()}:latest`));

  const canPullSelected =
    allowPull &&
    Boolean(localStatus?.ollama.running) &&
    value.trim().length > 0 &&
    !isSelectedInstalled &&
    effectiveSelectValue !== CUSTOM_OPTION &&
    effectiveSelectValue !== NO_LISTED_OPTION;

  const handleSelectChange = (nextVal: string) => {
    setPullError(null);
    if (nextVal === NO_LISTED_OPTION) {
      setNoListedSelected(true);
      setCustomMode(false);
      onOpenNoListed?.();
      return;
    }
    if (nextVal === CUSTOM_OPTION) {
      setNoListedSelected(false);
      setCustomMode(true);
      return;
    }
    setNoListedSelected(false);
    setCustomMode(false);
    onChange(nextVal);
  };

  const handlePull = async () => {
    const modelToPull = value.trim();
    if (!modelToPull) return;
    setPullError(null);
    try {
      const started = await api.pullLocalAiModel(modelToPull, baseUrl);
      setPullState(started);
    } catch (err) {
      setPullError(err instanceof Error ? err.message : "Failed to start model download.");
    }
  };

  return (
    <div className="space-y-1.5">
      <label className="block text-xs font-medium">
        <span>{label}</span>
        <select
          value={effectiveSelectValue}
          onChange={(e) => handleSelectChange(e.target.value)}
          className="mt-1 w-full min-h-[40px] rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600"
        >
          {installedModels.length > 0 && (
            <optgroup label="Installed Models (Ready to Use)">
              {installedModels.map((m) => (
                <option key={`inst:${m.name}`} value={m.name}>
                  {m.name} (Installed{m.size_label && m.size_label !== "0 B" ? ` - ${m.size_label}` : ""})
                </option>
              ))}
            </optgroup>
          )}

          <optgroup label="Ollama Model Catalog (Requires Ollama Engine)">
            {catalogModels.map((c) => (
              <option key={`cat:${c.id}`} value={c.id}>
                {c.label} [{c.installed ? "Installed" : c.size_hint}]
              </option>
            ))}
          </optgroup>

          <option value={NO_LISTED_OPTION}>No Listed (Install Other Local AI via Terminal)...</option>
          <option value={CUSTOM_OPTION}>Custom / Cloud Model Name (OpenAI, Gemini, Claude)...</option>
        </select>
      </label>

      {(effectiveSelectValue === CUSTOM_OPTION || effectiveSelectValue === NO_LISTED_OPTION) && (
        <div className="space-y-1.5">
          <input
            type="text"
            value={value}
            onChange={(e) => onChange(e.target.value)}
            placeholder="e.g. qwen2.5:7b, llama3.1, gpt-4o-mini, custom-local-model"
            className="w-full min-h-[40px] rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600"
          />
          {effectiveSelectValue === NO_LISTED_OPTION && !onOpenNoListed && (
            <div className="flex items-center justify-between gap-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 px-2.5 py-1.5 text-[11px]">
              <span className="text-slate-600 dark:text-slate-400">
                Need to install another local AI engine via shell?
              </span>
              <a
                href="/settings?no_listed=1"
                className="font-semibold text-accent underline underline-offset-2 hover:text-accent-hover"
              >
                Open No Listed Terminal in Settings
              </a>
            </div>
          )}
        </div>
      )}

      {selectedCatalogItem && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 px-2.5 py-1.5 text-[11px]">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`rounded px-1.5 py-0.5 font-mono font-semibold ${
                isSelectedInstalled
                  ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200"
                  : localStatus?.ollama.running
                  ? "bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-200"
                  : "bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300"
              }`}
            >
              {isSelectedInstalled
                ? "Model Installed"
                : localStatus?.ollama.running
                ? "Not Downloaded Yet"
                : "Requires Ollama Engine (Step 1)"}
            </span>
            <span className="text-slate-600 dark:text-slate-400">
              {isSelectedInstalled
                ? `${selectedCatalogItem.size_hint} ready in Ollama`
                : localStatus?.ollama.running
                ? `${selectedCatalogItem.size_hint} - Click Download Model to pull via Ollama`
                : `${selectedCatalogItem.size_hint} - Connect Ollama in Step 1 first`}
            </span>
          </div>

          {canPullSelected && (
            <button
              type="button"
              onClick={handlePull}
              disabled={Boolean(pullState?.active)}
              className="rounded bg-accent px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-accent-hover disabled:opacity-50"
            >
              {pullState?.active && pullState.model === value.trim()
                ? `Downloading ${pullState.percent}%...`
                : `Download Model (${value.trim()})`}
            </button>
          )}
        </div>
      )}

      {pullState?.active && pullState.model === value.trim() && (
        <div className="space-y-1 rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-2 text-[11px]">
          <div className="flex items-center justify-between font-mono">
            <span>Pulling {pullState.model}: {pullState.status}</span>
            <span>{pullState.percent}%</span>
          </div>
          <div className="h-1.5 w-full overflow-hidden rounded bg-slate-200 dark:bg-slate-800">
            <div
              className="h-full bg-accent transition-all duration-300"
              style={{ width: `${Math.max(4, pullState.percent)}%` }}
            />
          </div>
        </div>
      )}

      {pullError && (
        <div className="rounded border border-red-300 bg-red-50 px-2.5 py-1.5 text-[11px] text-red-800 dark:border-red-900 dark:bg-red-950/40 dark:text-red-200">
          {pullError}
        </div>
      )}
    </div>
  );
}
