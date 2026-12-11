"use client";

import { useEffect, useState } from "react";
import type { CrucialKeyPrompt, SecretMode } from "@/lib/types";

interface CrucialKeyModalProps {
  open: boolean;
  prompt: CrucialKeyPrompt | null;
  defaultMode?: SecretMode;
  onClose: () => void;
  onSubmit: (payload: {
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
  }) => Promise<void>;
}

export function CrucialKeyModal({
  open,
  prompt,
  defaultMode = "EPHEMERAL",
  onClose,
  onSubmit,
}: CrucialKeyModalProps) {
  const [mode, setMode] = useState<SecretMode>(defaultMode);
  const [label, setLabel] = useState("Project Auth Key");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [loginEndpoint, setLoginEndpoint] = useState("");
  const [usernameField, setUsernameField] = useState("username");
  const [passwordField, setPasswordField] = useState("password");
  const [bearerToken, setBearerToken] = useState("");
  const [cookie, setCookie] = useState("");
  const [customHeaderName, setCustomHeaderName] = useState("");
  const [customHeaderValue, setCustomHeaderValue] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setMode(defaultMode);
  }, [defaultMode]);

  useEffect(() => {
    if (!prompt?.trigger_endpoints?.length) return;
    const loginLike = prompt.trigger_endpoints.find((ep) =>
      /\/(login|signin|auth|session)/i.test(ep.url)
    );
    if (loginLike && !loginEndpoint) {
      setLoginEndpoint(loginLike.url);
    }
  }, [prompt, loginEndpoint]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const handleContinue = async (skip: boolean) => {
    setSubmitting(true);
    setError(null);
    try {
      const custom_headers: Record<string, string> = {};
      if (customHeaderName.trim() && customHeaderValue.trim()) {
        custom_headers[customHeaderName.trim()] = customHeaderValue.trim();
      }
      await onSubmit({
        mode,
        label: label.trim() || "Project Auth Key",
        skip,
        credentials: skip
          ? {}
          : {
              username: username.trim() || undefined,
              password: password || undefined,
              bearer_token: bearerToken.trim() || undefined,
              cookie: cookie.trim() || undefined,
              custom_headers,
              login_endpoint: loginEndpoint.trim() || undefined,
              username_field: usernameField.trim() || "username",
              password_field: passwordField.trim() || "password",
              login_mode: "auto",
            },
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to submit Crucial Key");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="crucial-key-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4"
    >
      <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 p-6 shadow-xl">
        <div className="flex items-start justify-between gap-4">
          <div>
            <span className="inline-block rounded bg-amber-100 dark:bg-amber-950 px-2 py-0.5 font-mono text-xs font-semibold text-amber-800 dark:text-amber-200">
              WAITING_CRUCIAL_KEY
            </span>
            <h2 id="crucial-key-title" className="mt-2 text-lg font-bold text-slate-900 dark:text-slate-100">
              Inputing Crucial Key Required
            </h2>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">
              {prompt?.reason ||
                "The target returned protected endpoints during Phase 1. Provide credentials or tokens to continue authenticated testing."}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="min-h-[36px] rounded border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            Close
          </button>
        </div>

        {prompt?.trigger_endpoints && prompt.trigger_endpoints.length > 0 && (
          <div className="mt-4 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3">
            <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">
              Detected Protected Endpoints
            </div>
            <ul className="mt-1.5 space-y-1 text-xs font-mono text-slate-700 dark:text-slate-300">
              {prompt.trigger_endpoints.map((ep, idx) => (
                <li key={idx} className="break-all">
                  [{ep.status_code}] {ep.method} {ep.url} ({ep.reasons.join(", ")})
                </li>
              ))}
            </ul>
          </div>
        )}

        <div className="mt-4 space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Username / Email
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="admin@example.com"
                className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
              />
            </label>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Password
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••"
                className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
              />
            </label>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 sm:col-span-2">
              Login Exchange Endpoint (optional, for JSON/Form login)
              <input
                type="url"
                value={loginEndpoint}
                onChange={(e) => setLoginEndpoint(e.target.value)}
                placeholder="http://localhost:17430/rest/user/login"
                className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-xs"
              />
            </label>
            <div className="grid grid-cols-2 gap-2">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                User Field
                <input
                  type="text"
                  value={usernameField}
                  onChange={(e) => setUsernameField(e.target.value)}
                  className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2 py-2 font-mono text-xs"
                />
              </label>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Pass Field
                <input
                  type="text"
                  value={passwordField}
                  onChange={(e) => setPasswordField(e.target.value)}
                  className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2 py-2 font-mono text-xs"
                />
              </label>
            </div>
          </div>

          <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
            Bearer Token / JWT
            <input
              type="password"
              value={bearerToken}
              onChange={(e) => setBearerToken(e.target.value)}
              placeholder="eyJhbGciOi..."
              className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-sm"
            />
          </label>

          <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
            Session Cookie
            <input
              type="text"
              value={cookie}
              onChange={(e) => setCookie(e.target.value)}
              placeholder="sessionid=abc123; csrftoken=xyz"
              className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-sm"
            />
          </label>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Custom Header Name (optional)
              <input
                type="text"
                value={customHeaderName}
                onChange={(e) => setCustomHeaderName(e.target.value)}
                placeholder="X-API-Key"
                className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-sm"
              />
            </label>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Custom Header Value
              <input
                type="password"
                value={customHeaderValue}
                onChange={(e) => setCustomHeaderValue(e.target.value)}
                placeholder="secret-value"
                className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 font-mono text-sm"
              />
            </label>
          </div>
        </div>

        <fieldset className="mt-5 rounded border border-slate-200 dark:border-slate-800 p-3.5">
          <legend className="px-1 text-xs font-semibold text-slate-700 dark:text-slate-300">
            Crucial Key Storage Mode (All values masked as ***REDACTED*** in logs & AI)
          </legend>
          <div className="mt-2 grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label
              className={`cursor-pointer rounded border p-3 text-xs ${
                mode === "EPHEMERAL"
                  ? "border-accent bg-red-50/70 dark:border-red-600 dark:bg-red-950/40"
                  : "border-slate-200 dark:border-slate-800"
              }`}
            >
              <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-slate-100">
                <input
                  type="radio"
                  name="secret-mode"
                  checked={mode === "EPHEMERAL"}
                  onChange={() => setMode("EPHEMERAL")}
                />
                Ephemeral (Delete Immediately)
              </div>
              <p className="mt-1 text-slate-600 dark:text-slate-400">
                Held temporarily in memory/Redis only and wiped immediately once Phase 2 completes. Never written to DB.
              </p>
            </label>

            <label
              className={`cursor-pointer rounded border p-3 text-xs ${
                mode === "PERSISTENT"
                  ? "border-accent bg-red-50/70 dark:border-red-600 dark:bg-red-950/40"
                  : "border-slate-200 dark:border-slate-800"
              }`}
            >
              <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-slate-100">
                <input
                  type="radio"
                  name="secret-mode"
                  checked={mode === "PERSISTENT"}
                  onChange={() => setMode("PERSISTENT")}
                />
                Persistent (AES-256-GCM Encrypted)
              </div>
              <p className="mt-1 text-slate-600 dark:text-slate-400">
                Encrypted with AES-256-GCM for this project so future scans can reuse it automatically.
              </p>
            </label>
          </div>

          {mode === "PERSISTENT" && (
            <label className="mt-3 block text-xs font-medium text-slate-700 dark:text-slate-300">
              Credential Label
              <input
                type="text"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                className="mt-1 w-full rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-sm"
              />
            </label>
          )}
        </fieldset>

        {error && (
          <div className="mt-3 rounded border border-red-300 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-900 dark:bg-red-950/40 dark:text-red-200">
            {error}
          </div>
        )}

        <div className="mt-5 flex flex-wrap items-center justify-end gap-3">
          <button
            type="button"
            disabled={submitting}
            onClick={() => handleContinue(true)}
            className="min-h-[42px] rounded border border-slate-300 dark:border-slate-700 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
          >
            Skip Auth & Continue Unauthenticated
          </button>
          <button
            type="button"
            disabled={submitting}
            onClick={() => handleContinue(false)}
            className="min-h-[42px] rounded bg-accent px-5 py-2 text-sm font-semibold text-white hover:bg-accent-hover disabled:opacity-50"
          >
            {submitting ? "Resuming..." : "Apply Crucial Key & Continue Phase 2"}
          </button>
        </div>
      </div>
    </div>
  );
}
