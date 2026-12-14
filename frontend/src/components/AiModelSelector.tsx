"use client";

import { useState } from "react";
import type { LocalAiStatusData } from "@/lib/types";

interface AiModelSelectorProps {
  value: string;
  onChange: (modelName: string) => void;
  localStatus: LocalAiStatusData | null;
  label?: string;
}

const CUSTOM_OPTION = "__custom__";

export function AiModelSelector({
  value,
  onChange,
  localStatus,
  label = "AI Model",
}: AiModelSelectorProps) {
  const availableModels = localStatus?.installed_models ?? [];
  const availableLower = new Set(availableModels.map((m) => m.name.toLowerCase()));
  const trimmed = value.trim();
  const isAvailable = trimmed !== "" && availableLower.has(trimmed.toLowerCase());

  const [customMode, setCustomMode] = useState(false);
  const selectValue = customMode || (!isAvailable && availableModels.length > 0) || availableModels.length === 0 ? CUSTOM_OPTION : trimmed;

  return (
    <div className="space-y-1.5">
      <label className="block text-xs font-medium">
        <span>{label}</span>
        <select
          value={selectValue}
          onChange={(e) => {
            const next = e.target.value;
            if (next === CUSTOM_OPTION) {
              setCustomMode(true);
              return;
            }
            setCustomMode(false);
            onChange(next);
          }}
          className="mt-1 w-full min-h-[40px] rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600"
        >
          {availableModels.length > 0 && (
            <optgroup label="Available AI Models">
              {availableModels.map((m) => (
                <option key={m.name} value={m.name}>
                  {m.name}{m.size_label && m.size_label !== "0 B" ? ` (${m.size_label})` : ""}
                </option>
              ))}
            </optgroup>
          )}
          <option value={CUSTOM_OPTION}>Custom / Configured API Model...</option>
        </select>
      </label>

      {selectValue === CUSTOM_OPTION && (
        <input
          type="text"
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder="e.g. llama3.1, qwen2.5:7b, gpt-4o-mini"
          className="w-full min-h-[40px] rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600"
        />
      )}

      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-600 dark:text-slate-400">
        <span>
          {availableModels.length > 0
            ? `${availableModels.length} available model(s) detected`
            : "No local models detected"}
        </span>
        <a
          href="/settings?terminal=1"
          className="font-semibold text-accent underline underline-offset-2 hover:text-accent-hover"
        >
          Add AI via Terminal / Enter API
        </a>
      </div>
    </div>
  );
}
