export type ScanState =
  | "START_TESTING"
  | "PROCESS_TESTING_PHASE_1"
  | "WAITING_CRUCIAL_KEY"
  | "PROCESS_TESTING_CONTINUE"
  | "SHOW_REPORTING"
  | "EXPORT_REPORTING_INTO_DOCUMENT"
  | "COMPLETED"
  | "FAILED"
  | "CANCELLED";

export type SecretMode = "EPHEMERAL" | "PERSISTENT";
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type ReportFormat = "markdown" | "pdf" | "docx";

export interface AIConfig {
  base_url: string;
  api_key: string;
  model: string;
  temperature: number;
}

export interface PretestReportConfig {
  language: string;
  format: ReportFormat;
  sections: string[];
  auto_export: boolean;
  ai: AIConfig;
}

export interface CrucialKeyTrigger {
  method: string;
  url: string;
  status_code: number;
  reasons: string[];
}

export interface CrucialKeyPrompt {
  reason: string;
  suggested_fields: string[];
  trigger_endpoints: CrucialKeyTrigger[];
}

export interface ReportDocumentItem {
  id: string;
  format: ReportFormat;
  language: string;
  ai_endpoint: string;
  ai_model: string;
  content_markdown: string;
  created_at: string | null;
}

export interface ScanJobItem {
  id: string;
  project_id: string;
  state: ScanState;
  target_url: string;
  allowed_scopes: string[];
  scan_config: Record<string, unknown>;
  pretest_report_config: PretestReportConfig;
  crucial_key_prompt: CrucialKeyPrompt | null;
  secret_mode: string;
  error_message: string | null;
  has_report: boolean;
  created_at: string | null;
  updated_at: string | null;
  finished_at: string | null;
  documents?: ReportDocumentItem[];
}

export interface FindingItem {
  id: string;
  source_tool: string;
  category: string;
  severity: Severity;
  title: string;
  endpoint: string;
  parameter: string | null;
  description: string;
  remediation: string;
  evidence: Record<string, unknown>;
  raw_tool_output: string;
}

export interface NetworkEventItem {
  id: string;
  source_tool: string;
  method: string;
  url: string;
  status_code: number;
  latency_ms: number;
  request_headers: Record<string, unknown>;
  request_body: string;
  response_headers: Record<string, unknown>;
  response_snippet: string;
  tags: string[];
}

export interface TimingBreakdown {
  avg: number;
  min: number;
  med: number;
  max: number;
  p90: number;
  p95: number;
}

export interface LoadStepMetricItem {
  step: number;
  total_steps: number;
  target_vus: number;
  duration_seconds: number;
  requests: number;
  errors: number;
  rps: number;
  avg_latency_ms: number;
  p95_latency_ms: number;
  error_rate_percent: number;
  status: string;
}

export interface PerformanceMetricItem {
  endpoint: string;
  vus: number;
  vus_max?: number;
  k6_steps?: number;
  duration_seconds: number;
  total_requests: number;
  rps: number;
  iterations?: number;
  iterations_per_sec?: number;
  data_received_bytes?: number;
  data_received_rate_bps?: number;
  data_sent_bytes?: number;
  data_sent_rate_bps?: number;
  p95_latency_ms: number;
  avg_latency_ms: number;
  error_rate_percent: number;
  rate_limited_429_count: number;
  thresholds_passed: boolean;
  max_safe_vus?: number | null;
  breaking_point_step?: number | null;
  breaking_point_vus?: number | null;
  breaking_reason?: string | null;
  step_breakdown?: LoadStepMetricItem[];
  timings?: Record<string, TimingBreakdown>;
}

export interface UnifiedReport {
  scan_id: string;
  target: string;
  generated_at: string;
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    total_endpoints: number;
    sqlmap_candidates: number;
    performance_score: string;
  };
  findings: FindingItem[];
  endpoints: NetworkEventItem[];
  performance_metrics: PerformanceMetricItem[];
  errors: string[];
}

export interface ScanLogItem {
  id?: number;
  level: string;
  phase: string;
  source: string;
  message: string;
  timestamp: string | null;
}

export interface ProjectItem {
  id: string;
  name: string;
  target_url: string;
  allowed_scopes: string[];
  created_at: string | null;
}

export interface ProjectCredentialItem {
  id: string;
  project_id: string;
  label: string;
  key_type: string;
  created_at: string | null;
}

export interface AppSettingsData {
  ai_base_url: string;
  has_api_key: boolean;
  ai_model: string;
  default_language: string;
  default_format: ReportFormat;
  default_sections: string[];
  redact_sensitive_data: boolean;
  max_cpu_percent?: number;
  gpu_mode?: "auto" | "gpu" | "cpu";
  browser_view_mode?: "off" | "screencast" | "novnc";
}

export interface BrowserFrameEvent {
  available?: boolean;
  type?: string;
  mode?: string;
  url?: string;
  action?: string;
  image_b64?: string;
  timestamp?: string;
}

export interface NovncCapabilitiesData {
  installed: boolean;
  running: boolean;
  platform: string;
  in_docker: boolean;
  supports_native_desktop: boolean;
  missing_packages: string[];
  web_dir: string | null;
  ws_port: number;
  install_state: {
    active: boolean;
    status: string;
    error: string | null;
    finished_at: string | null;
  };
}

export interface SystemResourcesData {
  cpu_count: number;
  cpu_usage_percent: number;
  max_cpu_percent: number;
  worker_cap: number;
  gpu_mode: "auto" | "gpu" | "cpu";
  gpu: {
    available: boolean;
    vendor: string;
    device_name: string;
    dri_render_nodes: string[];
    nvidia_nodes: string[];
  };
}

export interface LocalAiInstalledModel {
  name: string;
  size_bytes: number;
  size_label: string;
  family: string;
  parameter_size: string;
  modified_at: string;
}

export interface LocalAiCatalogModel {
  id: string;
  label: string;
  family: string;
  size_hint: string;
  recommended_for: string;
  installed: boolean;
}

export interface LocalAiPullState {
  active: boolean;
  model: string | null;
  status: string;
  completed_bytes: number;
  total_bytes: number;
  percent: number;
  error: string | null;
  finished_at: string | null;
}

export interface LocalAiInstallState {
  active: boolean;
  status: string;
  method: string | null;
  log: string;
  error: string | null;
  finished_at: string | null;
}

export interface LocalAiStatusData {
  environment: {
    in_docker: boolean;
    platform: string;
    can_auto_install_runtime: boolean;
  };
  ollama: {
    installed: boolean;
    running: boolean;
    version: string | null;
    url: string | null;
    openai_base_url: string | null;
    cli_detected: boolean;
    checked_roots: string[];
  };
  installed_models: LocalAiInstalledModel[];
  recommended_models: LocalAiCatalogModel[];
  pull_state: LocalAiPullState;
  install_state: LocalAiInstallState;
  setup_commands: {
    docker_compose: string;
    linux_host: string;
    pull_qwen: string;
  };
}

export interface LocalAiTerminalStatus {
  enabled: boolean;
  in_docker: boolean;
  platform: string;
  shell: string;
  cwd: string;
  running: boolean;
  last_command: string | null;
  exit_code: number | null;
  output: string;
  started_at: string | null;
  finished_at: string | null;
}
