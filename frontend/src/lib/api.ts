import type {
  AIConfig,
  AppSettingsData,
  BrowserFrameEvent,
  LocalAiInstallState,
  LocalAiPullState,
  LocalAiStatusData,
  LocalAiTerminalStatus,
  NovncCapabilitiesData,
  PretestReportConfig,
  ProjectCredentialItem,
  ProjectItem,
  ReportDocumentItem,
  ReportFormat,
  ScanJobItem,
  ScanLogItem,
  SecretMode,
  SystemResourcesData,
  UnifiedReport,
} from "./types";

export const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:17410";
export const WS_BASE = process.env.NEXT_PUBLIC_WS_URL || "ws://localhost:17410";

function isLocalhostUrl(url: string): boolean {
  return /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(url.trim()) || /^wss?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(url.trim());
}

export function getApiBase(): string {
  const configured = (process.env.NEXT_PUBLIC_API_URL || "").trim();
  if (typeof window !== "undefined") {
    if (!configured || isLocalhostUrl(configured)) {
      // Same-origin `/api/*` (proxied by Next.js server to backend) works seamlessly
      // behind HTTPS reverse proxies (e.g. https://aisec.amlabar.my.id) and local HTTP without :17410.
      return "";
    }
  }
  return configured;
}

export function getWsBase(): string {
  const configured = (process.env.NEXT_PUBLIC_WS_URL || "").trim();
  if (typeof window !== "undefined") {
    if (!configured || isLocalhostUrl(configured)) {
      const wsProto = window.location.protocol === "https:" ? "wss:" : "ws:";
      if (window.location.protocol === "https:") {
        return `${wsProto}//${window.location.host}`;
      }
      const port = (() => {
        try {
          return new URL((configured || "ws://localhost:17410").replace(/^ws/i, "http")).port || "17410";
        } catch {
          return "17410";
        }
      })();
      return `${wsProto}//${window.location.hostname}:${port}`;
    }
  }
  return configured || "ws://localhost:17410";
}

export function getAdminToken(): string {
  if (typeof window === "undefined") return "";
  return localStorage.getItem("aisec_admin_token") || "";
}

export const UNAUTHORIZED_EVENT = "aisec:unauthorized";

// Download links and the noVNC iframe cannot send headers, so the backend accepts this cookie for those reads.
export function syncAdminTokenCookie(): void {
  const token = getAdminToken();
  const secure = window.location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `aisec_admin_token=${encodeURIComponent(token)}; Path=/api; SameSite=Strict${secure}${token ? "" : "; Max-Age=0"}`;
}

export function setAdminToken(token: string): void {
  if (typeof window === "undefined") return;
  if (token.trim()) {
    localStorage.setItem("aisec_admin_token", token.trim());
  } else {
    localStorage.removeItem("aisec_admin_token");
  }
  syncAdminTokenCookie();
}

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const adminToken = getAdminToken();
  const res = await fetch(`${getApiBase()}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(adminToken ? { "X-AISec-Token": adminToken } : {}),
      ...(init?.headers || {}),
    },
    cache: "no-store",
  });
  if (!res.ok) {
    if (res.status === 401 && typeof window !== "undefined") {
      window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
    }
    let message = `HTTP ${res.status}`;
    try {
      const body = await res.json();
      if (body?.detail) {
        message = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
      }
    } catch {
      // ignore parse failure
    }
    throw new Error(message);
  }
  return res.json() as Promise<T>;
}

export const api = {
  listScans: () => apiFetch<ScanJobItem[]>("/api/scans"),
  getScan: (scanId: string) => apiFetch<ScanJobItem>(`/api/scans/${scanId}`),
  getScanReport: (scanId: string) => apiFetch<UnifiedReport>(`/api/scans/${scanId}/report`),
  getScanLogs: (scanId: string) => apiFetch<ScanLogItem[]>(`/api/scans/${scanId}/logs`),
  listProjects: () => apiFetch<ProjectItem[]>("/api/projects"),
  deleteProject: (projectId: string) =>
    apiFetch<{ status: string; id: string }>(`/api/projects/${projectId}`, { method: "DELETE" }),
  clearProjects: () =>
    apiFetch<{ status: string; deleted_projects: number; deleted_credentials: number }>("/api/projects", {
      method: "DELETE",
    }),
  listProjectCredentials: (projectId: string) =>
    apiFetch<ProjectCredentialItem[]>(`/api/projects/${projectId}/credentials`),
  deleteCredential: (credId: string) =>
    apiFetch<{ status: string }>(`/api/credentials/${credId}`, { method: "DELETE" }),
  startScan: (payload: {
    project_name: string;
    target_url: string;
    allowed_scopes: string[];
    authorization_confirmed: boolean;
    default_secret_mode: SecretMode;
    reuse_credential_id: string | null;
    scan_config: Record<string, unknown>;
    pretest_report_config: PretestReportConfig;
  }) => apiFetch<ScanJobItem>("/api/scans/start", { method: "POST", body: JSON.stringify(payload) }),
  submitCrucialKey: (
    scanId: string,
    payload: {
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
    }
  ) => apiFetch<ScanJobItem>(`/api/scans/${scanId}/crucial-key`, { method: "POST", body: JSON.stringify(payload) }),
  cancelScan: (scanId: string) => apiFetch<ScanJobItem>(`/api/scans/${scanId}/cancel`, { method: "POST" }),
  deleteScan: (scanId: string) =>
    apiFetch<{ status: string; id: string }>(`/api/scans/${scanId}`, { method: "DELETE" }),
  clearScanHistory: (includeActive = false) =>
    apiFetch<{ status: string; deleted_count: number }>(`/api/scans?include_active=${includeActive}`, {
      method: "DELETE",
    }),
  exportDocument: (
    scanId: string,
    payload: {
      format?: ReportFormat;
      language?: string;
      sections?: string[];
      ai?: Partial<AIConfig>;
    }
  ) => apiFetch<ReportDocumentItem>(`/api/scans/${scanId}/export`, { method: "POST", body: JSON.stringify(payload) }),
  downloadUrl: (scanId: string, docId: string) => `${getApiBase()}/api/scans/${scanId}/documents/${docId}/download`,
  wsUrl: (scanId: string) => {
    const tok = getAdminToken();
    const base = getWsBase();
    return tok ? `${base}/ws/scans/${scanId}?token=${encodeURIComponent(tok)}` : `${base}/ws/scans/${scanId}`;
  },
  replayRequest: (payload: { scan_id?: string; method: string; url: string; headers: Record<string, string>; body: string }) =>
    apiFetch<{ status_code: number; latency_ms: number; headers: Record<string, string>; body: string }>(
      "/api/tools/repeater",
      { method: "POST", body: JSON.stringify(payload) }
    ),
  getSettings: () => apiFetch<AppSettingsData>("/api/settings"),
  getSystemResources: () => apiFetch<SystemResourcesData>("/api/system/resources"),
  updateSettings: (payload: {
    ai_base_url?: string;
    ai_api_key?: string;
    ai_model?: string;
    default_language?: string;
    default_format?: ReportFormat;
    default_sections?: string[];
    redact_sensitive_data?: boolean;
    max_cpu_percent?: number;
    gpu_mode?: "auto" | "gpu" | "cpu";
    browser_view_mode?: "off" | "screencast" | "novnc";
  }) => apiFetch<AppSettingsData>("/api/settings", { method: "PUT", body: JSON.stringify(payload) }),
  getScanBrowserFrame: (scanId: string) => apiFetch<BrowserFrameEvent>(`/api/scans/${scanId}/browser-frame`),
  getNovncStatus: () => apiFetch<NovncCapabilitiesData>("/api/browser/novnc/status"),
  installNovnc: () =>
    apiFetch<{ ok: boolean; action: string; detail?: string; capabilities?: NovncCapabilitiesData; install_state?: NovncCapabilitiesData["install_state"] }>(
      "/api/browser/novnc/install",
      { method: "POST" }
    ),
  novncWsParams: (): string => {
    const base = getWsBase();
    const tok = getAdminToken();
    try {
      const parsed = new URL(base);
      const encrypt = parsed.protocol === "wss:" ? "1" : "0";
      const port = parsed.port || (encrypt === "1" ? "443" : "80");
      const rawPath = tok ? `ws/browser/novnc?token=${encodeURIComponent(tok)}` : "ws/browser/novnc";
      return `autoconnect=1&resize=scale&encrypt=${encrypt}&host=${encodeURIComponent(parsed.hostname)}&port=${encodeURIComponent(port)}&path=${encodeURIComponent(rawPath)}`;
    } catch {
      const rawPath = tok ? `ws/browser/novnc?token=${encodeURIComponent(tok)}` : "ws/browser/novnc";
      return `autoconnect=1&resize=scale&path=${encodeURIComponent(rawPath)}`;
    }
  },
  testAiConnection: (payload: AIConfig) =>
    apiFetch<{ ok: boolean; detail: string }>("/api/settings/test-ai", { method: "POST", body: JSON.stringify(payload) }),
  getLocalAiStatus: (baseUrl?: string) =>
    apiFetch<LocalAiStatusData>(`/api/ai/local/status${baseUrl ? `?base_url=${encodeURIComponent(baseUrl)}` : ""}`),
  pullLocalAiModel: (model: string, baseUrl?: string) =>
    apiFetch<LocalAiPullState>("/api/ai/local/pull", {
      method: "POST",
      body: JSON.stringify({ model, base_url: baseUrl || undefined }),
    }),
  getLocalAiPullStatus: () =>
    apiFetch<{ pull_state: LocalAiPullState; install_state: LocalAiInstallState }>("/api/ai/local/pull/status"),
  // Callers must have asked the operator first: consent=true lets the server install software.
  installLocalAiRuntime: (baseUrl?: string) =>
    apiFetch<{
      ok: boolean;
      action: string;
      detail?: string;
      supported_in_container?: boolean;
      setup_commands?: Record<string, string>;
      install_state?: LocalAiInstallState;
      ollama?: LocalAiStatusData["ollama"];
    }>(`/api/ai/local/install?consent=true${baseUrl ? `&base_url=${encodeURIComponent(baseUrl)}` : ""}`, { method: "POST" }),
  getTerminalStatus: () => apiFetch<LocalAiTerminalStatus>("/api/ai/local/terminal/status"),
  execTerminalCommand: (command: string) =>
    apiFetch<LocalAiTerminalStatus>("/api/ai/local/terminal/exec", {
      method: "POST",
      body: JSON.stringify({ command }),
    }),
  stopTerminalCommand: () =>
    apiFetch<LocalAiTerminalStatus>("/api/ai/local/terminal/stop", { method: "POST" }),
  clearTerminalOutput: () =>
    apiFetch<LocalAiTerminalStatus>("/api/ai/local/terminal/clear", { method: "POST" }),
  getProxyStatus: () =>
    apiFetch<{ online: boolean; proxy_port: number; detail: unknown }>("/api/proxy/status"),
  clearProxyTraffic: () =>
    apiFetch<{ cleared: boolean }>("/api/proxy/clear", { method: "POST" }),
};
