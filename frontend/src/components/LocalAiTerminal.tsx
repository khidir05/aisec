"use client";

import { useEffect, useRef, useState } from "react";
import { api } from "@/lib/api";
import type { LocalAiTerminalStatus } from "@/lib/types";

interface LocalAiTerminalProps {
  onAiChanged?: () => Promise<void> | void;
  onClose?: () => void;
}

export function LocalAiTerminal({ onAiChanged, onClose }: LocalAiTerminalProps) {
  const [status, setStatus] = useState<LocalAiTerminalStatus | null>(null);
  const [command, setCommand] = useState("");
  const [history, setHistory] = useState<string[]>([]);
  const [histIdx, setHistIdx] = useState(-1);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const outputRef = useRef<HTMLPreElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const prevRunningRef = useRef(false);

  const fetchStatus = async () => {
    try {
      const st = await api.getTerminalStatus();
      setStatus(st);
      if (prevRunningRef.current && !st.running) {
        onAiChanged?.();
      }
      prevRunningRef.current = st.running;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to reach terminal status endpoint.");
    }
  };

  useEffect(() => {
    fetchStatus();
    inputRef.current?.focus();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!status?.running) return;
    const timer = setInterval(fetchStatus, 350);
    return () => clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status?.running]);

  useEffect(() => {
    if (outputRef.current) {
      outputRef.current.scrollTop = outputRef.current.scrollHeight;
    }
  }, [status?.output]);

  const runCommand = async (rawCmd?: string) => {
    const cmd = (rawCmd ?? command).trim();
    if (!cmd || busy || status?.running) return;
    setError(null);
    setBusy(true);
    try {
      const next = await api.execTerminalCommand(cmd);
      prevRunningRef.current = next.running;
      setStatus(next);
      setHistory((prev) => (prev[prev.length - 1] === cmd ? prev : [...prev.slice(-49), cmd]));
      setHistIdx(-1);
      if (!rawCmd) setCommand("");
      if (!next.running) {
        onAiChanged?.();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to run command.");
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    setError(null);
    try {
      const next = await api.stopTerminalCommand();
      prevRunningRef.current = next.running;
      setStatus(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to stop process.");
    }
  };

  const handleClear = async () => {
    setError(null);
    try {
      const next = await api.clearTerminalOutput();
      setStatus(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to clear terminal.");
    }
  };

  // Mirrors the server allowlist in backend/app/core/ai_local.py.
  const isWindows = status?.platform === "win32";
  const presets = [
    ...(isWindows
      ? [{ label: "Install Ollama", cmd: "winget install -e --id Ollama.Ollama --accept-source-agreements --accept-package-agreements" }]
      : []),
    { label: "Pull Qwen 2.5 (7B)", cmd: "ollama pull qwen2.5:7b" },
    { label: "Pull DeepSeek R1 (7B)", cmd: "ollama pull deepseek-r1:7b" },
    { label: "vLLM Server", cmd: "pip install vllm" },
    { label: "llama-cpp-python Server", cmd: "pip install \"llama-cpp-python[server]\"" },
    { label: "Check Local Runtimes", cmd: "which ollama python3 pip uv" },
  ];

  return (
    <div
      id="no-listed-terminal"
      className="rounded-lg border border-red-300 dark:border-red-900/70 bg-slate-950 text-slate-100 p-3.5 space-y-2.5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2 text-xs">
        <div className="flex flex-wrap items-center gap-2 font-mono">
          <span className="font-bold text-red-400">Add Your AI Terminal</span>
          {status && (
            <>
              <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                {status.shell} ({status.in_docker ? "Docker Container" : "Host OS"})
              </span>
              <span className="max-w-[260px] truncate text-[11px] text-slate-400" title={status.cwd}>
                {status.cwd}
              </span>
              {status.running ? (
                <span className="rounded bg-amber-900/60 px-2 py-0.5 text-[11px] font-semibold text-amber-200">
                  Running...
                </span>
              ) : (
                status.exit_code !== null && (
                  <span
                    className={`rounded px-2 py-0.5 text-[11px] font-semibold ${
                      status.exit_code === 0 ? "bg-emerald-950 text-emerald-300" : "bg-red-950 text-red-300"
                    }`}
                  >
                    exit {status.exit_code}
                  </span>
                )
              )}
            </>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {status?.running && (
            <button
              type="button"
              onClick={handleStop}
              className="rounded bg-red-700 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-red-600"
            >
              Stop (Ctrl+C)
            </button>
          )}
          <button
            type="button"
            onClick={() => onAiChanged?.()}
            className="rounded border border-slate-700 px-2.5 py-1 text-[11px] text-slate-200 hover:bg-slate-800"
          >
            Refresh Models
          </button>
          <button
            type="button"
            onClick={handleClear}
            className="rounded border border-slate-700 px-2.5 py-1 text-[11px] text-slate-200 hover:bg-slate-800"
          >
            Clear
          </button>
          {onClose && (
            <button
              type="button"
              onClick={onClose}
              className="rounded border border-slate-700 px-2.5 py-1 text-[11px] text-slate-300 hover:bg-slate-800"
            >
              Hide
            </button>
          )}
        </div>
      </div>

      {status && !status.enabled && (
        <div className="rounded border border-red-800 bg-red-950/60 px-3 py-2 text-xs text-red-200">
          The web terminal is disabled. Set `AISEC_ENABLE_WEB_TERMINAL=true` and an admin token on the server to enable it.
        </div>
      )}

      {/* Quick Install Command Presets */}
      <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
        <span className="text-slate-400">Install Templates:</span>
        {presets.map((p) => (
          <button
            key={p.label}
            type="button"
            onClick={() => {
              setCommand(p.cmd);
              inputRef.current?.focus();
            }}
            className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-slate-200 hover:border-red-500 hover:text-white"
          >
            {p.label}
          </button>
        ))}
      </div>

      {/* Live Output Console */}
      <pre
        ref={outputRef}
        aria-label="No Listed Local AI Terminal output"
        className="h-56 overflow-y-auto whitespace-pre-wrap break-words rounded border border-slate-800 bg-black/70 p-3 font-mono text-xs leading-relaxed text-emerald-200"
      >
        {status?.output
          ? status.output
          : "# Pick a template above. Only allowlisted commands run (ollama, pip install for vLLM / llama-cpp-python); there is no shell."}
      </pre>

      {error && (
        <div className="rounded border border-red-800 bg-red-950/70 px-2.5 py-1.5 text-xs text-red-200">
          {error}
        </div>
      )}

      {/* Prompt Input Row (type=button avoids submitting parent Settings form) */}
      <div className="flex items-center gap-2">
        <span className="font-mono text-xs font-bold text-red-400">$</span>
        <input
          ref={inputRef}
          type="text"
          value={command}
          disabled={Boolean(status && !status.enabled)}
          onChange={(e) => setCommand(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              runCommand();
            } else if (e.key === "ArrowUp" && history.length > 0) {
              e.preventDefault();
              const nextIdx = histIdx === -1 ? history.length - 1 : Math.max(0, histIdx - 1);
              setHistIdx(nextIdx);
              setCommand(history[nextIdx]);
            } else if (e.key === "ArrowDown" && histIdx !== -1) {
              e.preventDefault();
              if (histIdx >= history.length - 1) {
                setHistIdx(-1);
                setCommand("");
              } else {
                const nextIdx = histIdx + 1;
                setHistIdx(nextIdx);
                setCommand(history[nextIdx]);
              }
            }
          }}
          placeholder="Enter an allowlisted command, e.g. ollama pull qwen2.5:7b"
          aria-label="Local AI terminal command input"
          className="flex-1 min-h-[38px] rounded border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-xs text-slate-100 placeholder-slate-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600"
        />
        <button
          type="button"
          disabled={busy || Boolean(status?.running) || !command.trim() || Boolean(status && !status.enabled)}
          onClick={() => runCommand()}
          className="min-h-[38px] rounded bg-accent px-4 py-1.5 text-xs font-semibold text-white hover:bg-accent-hover disabled:opacity-40"
        >
          {status?.running ? "Running..." : "Run"}
        </button>
      </div>
    </div>
  );
}
