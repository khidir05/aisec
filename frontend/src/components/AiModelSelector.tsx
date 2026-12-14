"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { LocalAiInstallState, LocalAiPullState, LocalAiStatusData } from "@/lib/types";

interface AiModelSelectorProps {
  value: string;
  onChange: (modelName: string) => void;
  baseUrl?: string;
  localStatus: LocalAiStatusData | null;
  onStatusRefresh?: () => Promise<void> | void;
  label?: string;
  allowPull?: boolean;
  showCards?: boolean;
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
  showCards = false,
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
  const [installState, setInstallState] = useState<LocalAiInstallState | null>(localStatus?.install_state ?? null);
  const [pullError, setPullError] = useState<string | null>(null);

  useEffect(() => {
    if (localStatus?.pull_state) {
      setPullState(localStatus.pull_state);
    }
    if (localStatus?.install_state) {
      setInstallState(localStatus.install_state);
    }
  }, [localStatus]);

  useEffect(() => {
    if (!pullState?.active && !installState?.active) return;
    const timer = setInterval(async () => {
      try {
        const res = await api.getLocalAiPullStatus();
        setPullState(res.pull_state);
        setInstallState(res.install_state);
        const stillBusy = res.pull_state.active || res.install_state.active;
        if (!stillBusy) {
          clearInterval(timer);
          if (res.pull_state.error) {
            setPullError(res.pull_state.error);
          } else if (res.install_state.error) {
            setPullError(res.install_state.error);
          } else {
            await onStatusRefresh?.();
          }
        }
      } catch {
        clearInterval(timer);
      }
    }, 800);
    return () => clearInterval(timer);
  }, [pullState?.active, installState?.active, onStatusRefresh]);

  const effectiveSelectValue = noListedSelected
    ? NO_LISTED_OPTION
    : customMode || (!isInInstalled && !isInCatalog && value.trim() !== "")
    ? CUSTOM_OPTION
    : value.trim() || "qwen2.5:7b";

  const isModelInstalled = (modelId: string): boolean => {
    const low = modelId.trim().toLowerCase();
    if (!low) return false;
    if (installedNamesLower.has(low) || installedNamesLower.has(`${low}:latest`)) return true;
    return Boolean(catalogModels.find((c) => c.id.toLowerCase() === low)?.installed);
  };

  const selectedCatalogItem = catalogModels.find((c) => c.id.toLowerCase() === value.trim().toLowerCase());
  const isSelectedInstalled = isModelInstalled(value);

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

  const handleInstallModel = async (targetModel?: string) => {
    const modelToPull = (targetModel ?? value).trim();
    if (!modelToPull) return;
    setNoListedSelected(false);
    setCustomMode(false);
    onChange(modelToPull);
    setPullError(null);
    try {
      const started = await api.pullLocalAiModel(modelToPull, baseUrl);
      setPullState(started);
    } catch (err) {
      setPullError(err instanceof Error ? err.message : "Failed to start model installation.");
    }
  };

  const handleInstallOllama = async () => {
    setPullError(null);
    try {
      const res = await api.installLocalAiRuntime(baseUrl);
      if (res.install_state) {
        setInstallState(res.install_state);
      }
      if (!res.ok) {
        setPullError(res.detail || "Unable to install Ollama automatically here. Use No Listed terminal.");
      } else if (!res.install_state?.active) {
        await onStatusRefresh?.();
      }
    } catch (err) {
      setPullError(err instanceof Error ? err.message : "Failed to install Ollama.");
    }
  };

  // Combine extra installed Ollama models that aren't in recommended catalog
  const extraInstalled = installedModels.filter(
    (m) => !catalogIdsLower.has(m.name.toLowerCase()) && !catalogIdsLower.has(m.name.replace(/:latest$/i, "").toLowerCase())
  );

  return (
    <div className="space-y-2">
      <label className="block text-xs font-medium">
        <span>{label}</span>
        <select
          value={effectiveSelectValue}
          onChange={(e) => handleSelectChange(e.target.value)}
          className="mt-1 w-full min-h-[40px] rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600"
        >
          {installedModels.length > 0 && (
            <optgroup label="Installed Local Models">
              {installedModels.map((m) => (
                <option key={`inst:${m.name}`} value={m.name}>
                  {m.name} [Installed{m.size_label && m.size_label !== "0 B" ? ` - ${m.size_label}` : ""}]
                </option>
              ))}
            </optgroup>
          )}

          <optgroup label="Popular Local AI (Qwen, DeepSeek, Llama, Gemma, Mistral)">
            {catalogModels.map((c) => (
              <option key={`cat:${c.id}`} value={c.id}>
                {c.label} [{c.installed ? "Installed" : c.size_hint}]
              </option>
            ))}
          </optgroup>

          <option value={NO_LISTED_OPTION}>No Listed (Open Terminal to Install Other Local AI)...</option>
          <option value={CUSTOM_OPTION}>Custom Model Name...</option>
        </select>
      </label>

      {(effectiveSelectValue === CUSTOM_OPTION || effectiveSelectValue === NO_LISTED_OPTION) && (
        <div className="space-y-1.5">
          <input
            type="text"
            value={value}
            onChange={(e) => onChange(e.target.value)}
            placeholder="e.g. qwen3:8b, deepseek-r1:7b, llama3.1, gpt-4o-mini"
            className="w-full min-h-[40px] rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600"
          />
          {effectiveSelectValue === NO_LISTED_OPTION && !onOpenNoListed && (
            <div className="flex items-center justify-between gap-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 px-2.5 py-1.5 text-[11px]">
              <span className="text-slate-600 dark:text-slate-400">
                Open the integrated shell terminal to install custom local AI engines:
              </span>
              <a
                href="/settings?no_listed=1"
                className="font-semibold text-accent underline underline-offset-2 hover:text-accent-hover"
              >
                Open Terminal in Settings
              </a>
            </div>
          )}
        </div>
      )}

      {!showCards && selectedCatalogItem && effectiveSelectValue !== CUSTOM_OPTION && effectiveSelectValue !== NO_LISTED_OPTION && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 px-2.5 py-1.5 text-[11px]">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`rounded px-1.5 py-0.5 font-mono font-semibold ${
                isSelectedInstalled
                  ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200"
                  : "bg-slate-200 text-slate-800 dark:bg-slate-800 dark:text-slate-200"
              }`}
            >
              {isSelectedInstalled ? "Installed" : "Not Installed"}
            </span>
            <span className="text-slate-600 dark:text-slate-400">{selectedCatalogItem.size_hint}</span>
          </div>

          {allowPull && !isSelectedInstalled && (
            <button
              type="button"
              onClick={() => handleInstallModel(value)}
              disabled={Boolean(pullState?.active)}
              className="rounded bg-accent px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-accent-hover disabled:opacity-50"
            >
              {pullState?.active && pullState.model === value.trim()
                ? `Installing ${pullState.percent}%...`
                : "Install"}
            </button>
          )}
        </div>
      )}

      {/* Visual Listed Local AI Catalog Grid (used in /settings Local mode) */}
      {showCards && (
        <div className="space-y-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-slate-900 dark:text-slate-100">
              Listed Local AI Models (Qwen, DeepSeek, Llama, Gemma, Mistral)
            </span>
            <button
              type="button"
              onClick={() => {
                setNoListedSelected(true);
                setCustomMode(false);
                onOpenNoListed?.();
              }}
              className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1 text-[11px] font-semibold hover:border-red-500 hover:text-accent"
            >
              No Listed (Open Terminal)
            </button>
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {/* Explicit Ollama Runtime Item (only installs when user clicks Install here) */}
            <div className="rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 p-2.5 text-xs">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="truncate font-semibold text-slate-900 dark:text-slate-100">Ollama Runtime</div>
                  <div className="truncate text-[11px] text-slate-500">
                    {localStatus?.ollama.running
                      ? `v${localStatus.ollama.version || "ready"} (running)`
                      : localStatus?.ollama.installed
                      ? `v${localStatus.ollama.version || "CLI"} (stopped)`
                      : "Engine for Qwen, DeepSeek, Llama"}
                  </div>
                </div>
                {localStatus?.ollama.running ? (
                  <span className="shrink-0 rounded bg-emerald-100 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200">
                    Installed
                  </span>
                ) : (
                  <button
                    type="button"
                    disabled={Boolean(installState?.active)}
                    onClick={handleInstallOllama}
                    className="shrink-0 rounded bg-accent px-2.5 py-0.5 text-[11px] font-semibold text-white hover:bg-accent-hover disabled:opacity-50"
                  >
                    {installState?.active ? "Installing..." : localStatus?.ollama.installed ? "Start" : "Install"}
                  </button>
                )}
              </div>
              {installState?.active && (
                <div className="mt-2 space-y-1">
                  <div className="truncate font-mono text-[10px] text-slate-600 dark:text-slate-300">{installState.status}</div>
                  <div className="h-1.5 w-full overflow-hidden rounded bg-slate-200 dark:bg-slate-800">
                    <div className="h-full w-2/3 animate-pulse bg-accent" />
                  </div>
                </div>
              )}
            </div>

            {extraInstalled.map((m) => {
              const isSelected = value.trim().toLowerCase() === m.name.toLowerCase();
              return (
                <div
                  key={`extra:${m.name}`}
                  onClick={() => {
                    setNoListedSelected(false);
                    setCustomMode(false);
                    onChange(m.name);
                  }}
                  className={`cursor-pointer rounded border p-2.5 text-xs transition-colors ${
                    isSelected
                      ? "border-red-600 bg-red-50/60 dark:border-red-700 dark:bg-red-950/30"
                      : "border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:border-slate-300 dark:hover:border-slate-700"
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="truncate font-mono font-semibold text-slate-900 dark:text-slate-100">{m.name}</div>
                      <div className="text-[11px] text-slate-500">{m.size_label || "local"}</div>
                    </div>
                    <span className="shrink-0 rounded bg-emerald-100 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200">
                      Installed
                    </span>
                  </div>
                </div>
              );
            })}

            {catalogModels.map((c) => {
              const installed = isModelInstalled(c.id);
              const isSelected = value.trim().toLowerCase() === c.id.toLowerCase();
              const isPullingThis = Boolean(pullState?.active && pullState.model === c.id);
              return (
                <div
                  key={c.id}
                  onClick={() => {
                    setNoListedSelected(false);
                    setCustomMode(false);
                    onChange(c.id);
                  }}
                  className={`cursor-pointer rounded border p-2.5 text-xs transition-colors ${
                    isSelected
                      ? "border-red-600 bg-red-50/60 dark:border-red-700 dark:bg-red-950/30"
                      : "border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:border-slate-300 dark:hover:border-slate-700"
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="truncate font-semibold text-slate-900 dark:text-slate-100">{c.id}</div>
                      <div className="truncate text-[11px] text-slate-500">{c.size_hint}</div>
                    </div>
                    {installed ? (
                      <span className="shrink-0 rounded bg-emerald-100 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200">
                        Installed
                      </span>
                    ) : (
                      <button
                        type="button"
                        disabled={Boolean(pullState?.active)}
                        onClick={(e) => {
                          e.stopPropagation();
                          handleInstallModel(c.id);
                        }}
                        className="shrink-0 rounded bg-accent px-2.5 py-0.5 text-[11px] font-semibold text-white hover:bg-accent-hover disabled:opacity-50"
                      >
                        {isPullingThis ? `${pullState?.percent ?? 0}%` : "Install"}
                      </button>
                    )}
                  </div>
                  {isPullingThis && pullState && (
                    <div className="mt-2 space-y-1">
                      <div className="flex justify-between font-mono text-[10px] text-slate-600 dark:text-slate-300">
                        <span className="truncate">{pullState.status}</span>
                        <span>{pullState.percent}%</span>
                      </div>
                      <div className="h-1.5 w-full overflow-hidden rounded bg-slate-200 dark:bg-slate-800">
                        <div
                          className="h-full bg-accent transition-all duration-300"
                          style={{ width: `${Math.max(5, pullState.percent)}%` }}
                        />
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {pullState?.active && (!showCards || !catalogIdsLower.has((pullState.model || "").toLowerCase())) && (
        <div className="space-y-1 rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-2 text-[11px]">
          <div className="flex items-center justify-between font-mono">
            <span>
              Installing {pullState.model}: {pullState.status}
            </span>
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
