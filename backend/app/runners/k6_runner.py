"""Grafana k6 runner: generates multi-step ramping VU load scripts, detects breaking points, and parses metrics."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

import httpx

from app.core.config import get_settings
from app.core.cpu_guard import CpuGovernor
from app.core.scope_guard import ScopeGuard
from app.core.security import LogRedactor
from app.runners.base_runner import BaseRunner, LogSink, RunnerResult


def compute_k6_stages(max_vus: int, duration_seconds: int, steps: int = 5) -> list[dict[str, int]]:
    """Divide max_vus into ascending incremental load stages over duration_seconds."""
    safe_vus = max(1, int(max_vus))
    safe_steps = max(1, min(int(steps or 1), 50))
    safe_dur = max(safe_steps, int(duration_seconds))

    base_step_dur = safe_dur // safe_steps
    remainder = safe_dur % safe_steps

    stages: list[dict[str, int]] = []
    for idx in range(1, safe_steps + 1):
        target_vus = safe_vus if idx == safe_steps else max(1, round((safe_vus * idx) / safe_steps))
        step_dur = base_step_dur + (1 if idx > (safe_steps - remainder) else 0)
        stages.append({"step": idx, "target_vus": target_vus, "duration_seconds": max(1, step_dur)})
    return stages


def build_k6_script(
    endpoints: list[str],
    vus: int,
    duration_seconds: int,
    auth_headers: dict[str, str] | None = None,
    steps: int = 5,
    rps: int | None = None,
) -> str:
    """Build a Grafana k6 step-ramp script tracking per-step latency, errors, and breaking point."""
    stages = compute_k6_stages(vus, duration_seconds, steps=steps)
    stage_js = ",\n    ".join(
        f"{{ duration: '{s['duration_seconds']}s', target: {s['target_vus']} }}" for s in stages
    )

    stage_ends_sec: list[int] = []
    acc = 0
    for s in stages:
        acc += s["duration_seconds"]
        stage_ends_sec.append(acc)

    step_count = len(stages)
    url_count = max(1, len(endpoints))
    headers_json = json.dumps(auth_headers or {})
    urls_json = json.dumps(endpoints)
    stage_ends_json = json.dumps(stage_ends_sec)
    rps_option = f"\n  rps: {int(rps)}," if rps else ""

    return f"""import http from 'k6/http';
import {{ check, sleep }} from 'k6';
import {{ Counter, Rate, Trend }} from 'k6/metrics';
import exec from 'k6/execution';

const rateLimited429 = new Counter('rate_limited_429');
const client4xxCount = new Counter('client_4xx_count');
const serviceErrorRate = new Rate('service_error_rate');
const TARGET_URLS = {urls_json};
const CUSTOM_HEADERS = {headers_json};
const STAGE_ENDS_SEC = {stage_ends_json};
const STEP_COUNT = {step_count};
const URL_COUNT = {url_count};
const FALLBACK_START_MS = Date.now();

const stepReqs = [];
const stepErrors = [];
const stepFailed = [];
const stepDuration = [];
for (let i = 1; i <= STEP_COUNT; i++) {{
  stepReqs.push(new Counter(`step_${{i}}_reqs`));
  stepErrors.push(new Counter(`step_${{i}}_errors`));
  stepFailed.push(new Rate(`step_${{i}}_failed`));
  stepDuration.push(new Trend(`step_${{i}}_duration`));
}}

const urlReqs = [];
const urlErrors = [];
const urlFailed = [];
const url429 = [];
const urlDuration = [];
for (let u = 0; u < URL_COUNT; u++) {{
  urlReqs.push(new Counter(`url_${{u}}_reqs`));
  urlErrors.push(new Counter(`url_${{u}}_errors`));
  urlFailed.push(new Rate(`url_${{u}}_failed`));
  url429.push(new Counter(`url_${{u}}_429`));
  urlDuration.push(new Trend(`url_${{u}}_duration`));
}}

function resolveStepIndex() {{
  let elapsedSec = (Date.now() - FALLBACK_START_MS) / 1000.0;
  try {{
    if (exec && exec.instance && typeof exec.instance.currentTestRunDuration === 'number') {{
      elapsedSec = exec.instance.currentTestRunDuration / 1000.0;
    }}
  }} catch (_e) {{}}
  for (let i = 0; i < STAGE_ENDS_SEC.length; i++) {{
    if (elapsedSec < STAGE_ENDS_SEC[i]) {{
      return i;
    }}
  }}
  return STEP_COUNT - 1;
}}

export const options = {{{rps_option}
  summaryTrendStats: ['avg', 'min', 'med', 'max', 'p(90)', 'p(95)'],
  gracefulStop: '3s',
  stages: [
    {stage_js}
  ],
  thresholds: {{
    http_req_duration: ['p(95)<2000'],
    service_error_rate: ['rate<0.15'],
  }},
}};

export default function () {{
  const stepIdx = resolveStepIndex();
  for (let u = 0; u < TARGET_URLS.length; u++) {{
    const url = TARGET_URLS[u];
    const res = http.get(url, {{ headers: CUSTOM_HEADERS, timeout: '8s' }});
    if (res.status === 429) {{
      rateLimited429.add(1);
      url429[u].add(1);
    }} else if (res.status >= 400 && res.status < 500) {{
      client4xxCount.add(1);
    }}
    const isErr = res.status === 0 || res.status >= 500 || res.status === 429;
    const durMs = res.timings && typeof res.timings.duration === 'number' ? res.timings.duration : 0;
    serviceErrorRate.add(isErr ? 1 : 0);

    stepReqs[stepIdx].add(1);
    if (isErr) {{
      stepErrors[stepIdx].add(1);
    }}
    stepFailed[stepIdx].add(isErr ? 1 : 0);
    stepDuration[stepIdx].add(durMs);

    urlReqs[u].add(1);
    if (isErr) {{
      urlErrors[u].add(1);
    }}
    urlFailed[u].add(isErr ? 1 : 0);
    urlDuration[u].add(durMs);

    check(res, {{
      'status is < 500': (r) => r.status > 0 && r.status < 500,
    }});
  }}
  sleep(0.2);
}}
"""


def _classify_step_status(requests: int, err_pct: float, p95_ms: float) -> str:
    if requests == 0:
        return "NO_DATA"
    if err_pct >= 25.0 or (err_pct >= 15.0 and p95_ms >= 2000.0):
        return "DOWN"
    if err_pct >= 5.0 or p95_ms >= 2000.0:
        return "DEGRADED"
    return "OK"


class K6Runner(BaseRunner):
    tool_name = "k6"

    def __init__(self, redactor: LogRedactor, log_sink: LogSink | None = None) -> None:
        super().__init__(redactor, log_sink)

    async def run(
        self,
        scope_guard: ScopeGuard,
        targets: list[dict[str, Any]],
        vus: int = 15,
        duration_seconds: int = 15,
        auth_headers: dict[str, str] | None = None,
        steps: int = 5,
        max_cpu_percent: int | None = None,
    ) -> RunnerResult:
        result = RunnerResult(source_tool=self.tool_name)
        settings = get_settings()
        cpu_pct = max_cpu_percent if max_cpu_percent is not None else settings.AISEC_MAX_CPU_PERCENT
        governor = CpuGovernor(max_cpu_percent=cpu_pct)

        safe_vus, safe_duration = scope_guard.clamp_k6_params(vus, duration_seconds)
        safe_steps = scope_guard.clamp_k6_steps(steps)
        stages = compute_k6_stages(safe_vus, safe_duration, steps=safe_steps)
        effective_duration = sum(s["duration_seconds"] for s in stages)

        urls = [t["url"] for t in targets if scope_guard.is_url_in_scope(t.get("url", ""))]
        if not urls:
            urls = [scope_guard.target_url]

        script_js = build_k6_script(
            urls,
            safe_vus,
            effective_duration,
            auth_headers=auth_headers,
            steps=safe_steps,
            rps=scope_guard.rate_limiter.rps if scope_guard.rate_limiter else None,
        )
        if scope_guard.rate_limiter:
            await self.emit_log("INFO", f"Load test is capped at the scan rate limit of {scope_guard.rate_limiter.rps} req/s.")
        await self.emit_log(
            "INFO",
            f"Running Step-Ramp Load Test (max_vus={safe_vus}, steps={safe_steps}, duration={effective_duration}s) on {len(urls)} endpoint(s)...",
        )
        for load_url in urls[:20]:
            await self.emit_log(
                "INFO",
                f"[LOAD] GET {load_url} (max_vus={safe_vus}, steps={safe_steps}, duration={effective_duration}s)",
            )

        exec_out = await self._execute(
            settings.RUNNER_MODE,
            settings.RUNNER_SERVICE_URL,
            settings.AISEC_RUNNER_TOKEN,
            script_js,
            effective_duration + 45,
            stages=stages,
            gomaxprocs=governor.max_workers(),
        )

        stdout = self.redactor.redact_text(exec_out.get("stdout", ""))
        stderr = self.redactor.redact_text(exec_out.get("stderr", ""))
        result.raw_output = stdout

        if stderr and exec_out.get("exit_code", 0) not in (0, 99):  # exit 99 when thresholds fail
            result.errors.append(f"Load engine error: {stderr[:300]}")
            await self.emit_log("WARN", f"Load engine notice: {stderr[:200]}")

        summary = exec_out.get("summary") or {}
        metrics_data = summary.get("metrics", {})
        http_reqs = metrics_data.get("http_reqs", {}).get("values", {})
        http_dur = metrics_data.get("http_req_duration", {}).get("values", {})
        svc_failed = metrics_data.get("service_error_rate", {}).get("values", {})
        http_failed = metrics_data.get("http_req_failed", {}).get("values", {})
        rl_429 = metrics_data.get("rate_limited_429", {}).get("values", {})
        data_recv = metrics_data.get("data_received", {}).get("values", {})
        data_sent = metrics_data.get("data_sent", {}).get("values", {})
        iters = metrics_data.get("iterations", {}).get("values", {})
        vus_max_val = metrics_data.get("vus_max", {}).get("values", {})

        total_reqs = int(http_reqs.get("count", 0) or 0)
        rps = round(float(http_reqs.get("rate", 0.0) or 0.0), 2)
        p95_ms = round(float(http_dur.get("p(95)", 0.0) or 0.0), 2)
        avg_ms = round(float(http_dur.get("avg", 0.0) or 0.0), 2)
        err_source = svc_failed if "rate" in svc_failed else http_failed
        err_rate_pct = round(float(err_source.get("rate", 0.0) or 0.0) * 100.0, 2)
        count_429 = int(rl_429.get("count", 0) or 0)
        thresholds_passed = (
            total_reqs > 0
            and exec_out.get("exit_code", 0) == 0
            and err_rate_pct < 15.0
            and p95_ms < 2000.0
        )

        # Parse step-by-step load ladder breakdown
        step_breakdown: list[dict[str, Any]] = []
        breaking_point_step: int | None = None
        breaking_point_vus: int | None = None
        breaking_reason: str | None = None
        max_safe_vus: int | None = None

        for st in stages:
            idx = st["step"]
            s_reqs = int((metrics_data.get(f"step_{idx}_reqs", {}).get("values") or {}).get("count", 0) or 0)
            s_errs = int((metrics_data.get(f"step_{idx}_errors", {}).get("values") or {}).get("count", 0) or 0)
            s_fail_vals = metrics_data.get(f"step_{idx}_failed", {}).get("values") or {}
            s_dur_vals = metrics_data.get(f"step_{idx}_duration", {}).get("values") or {}

            if "rate" in s_fail_vals:
                s_err_pct = round(float(s_fail_vals.get("rate", 0.0) or 0.0) * 100.0, 2)
            elif s_reqs > 0:
                s_err_pct = round((s_errs / s_reqs) * 100.0, 2)
            else:
                s_err_pct = 0.0

            s_avg = round(float(s_dur_vals.get("avg", 0.0) or 0.0), 2)
            s_p95 = round(float(s_dur_vals.get("p(95)", 0.0) or 0.0), 2)
            s_rps = round(s_reqs / max(1, st["duration_seconds"]), 2)
            s_status = _classify_step_status(s_reqs, s_err_pct, s_p95)

            step_entry = {
                "step": idx,
                "total_steps": safe_steps,
                "target_vus": st["target_vus"],
                "duration_seconds": st["duration_seconds"],
                "requests": s_reqs,
                "errors": s_errs,
                "rps": s_rps,
                "avg_latency_ms": s_avg,
                "p95_latency_ms": s_p95,
                "error_rate_percent": s_err_pct,
                "status": s_status,
            }
            step_breakdown.append(step_entry)

            if breaking_point_step is None:
                if s_status in {"DEGRADED", "DOWN"}:
                    breaking_point_step = idx
                    breaking_point_vus = st["target_vus"]
                    breaking_reason = (
                        f"Status {s_status}: error rate {s_err_pct}%, p95 latency {s_p95}ms at {st['target_vus']} concurrent VUs"
                    )
                elif s_reqs > 0:
                    max_safe_vus = st["target_vus"]

            log_lvl = "WARN" if s_status in {"DEGRADED", "DOWN"} else "INFO"
            await self.emit_log(
                log_lvl,
                f"[LOAD] Step {idx}/{safe_steps} ({st['target_vus']} VUs, {st['duration_seconds']}s): reqs={s_reqs}, rps={s_rps}, p95={s_p95}ms, err={s_err_pct}% -> {s_status}",
            )

        if total_reqs == 0:
            max_safe_vus = 0
        elif breaking_point_step is not None and max_safe_vus is None:
            max_safe_vus = 0
        elif breaking_point_step is None and max_safe_vus is None:
            max_safe_vus = safe_vus

        timing_keys = [
            "http_req_blocked",
            "http_req_connecting",
            "http_req_duration",
            "http_req_receiving",
            "http_req_sending",
            "http_req_tls_handshaking",
            "http_req_waiting",
            "iteration_duration",
        ]
        timings: dict[str, dict[str, float]] = {}
        for tkey in timing_keys:
            vals = metrics_data.get(tkey, {}).get("values") or {}
            if vals:
                timings[tkey] = {
                    "avg": round(float(vals.get("avg", 0.0) or 0.0), 3),
                    "min": round(float(vals.get("min", 0.0) or 0.0), 3),
                    "med": round(float(vals.get("med", 0.0) or 0.0), 3),
                    "max": round(float(vals.get("max", 0.0) or 0.0), 3),
                    "p90": round(float(vals.get("p(90)", 0.0) or 0.0), 3),
                    "p95": round(float(vals.get("p(95)", 0.0) or 0.0), 3),
                }

        vus_max = int(vus_max_val.get("max") or vus_max_val.get("value") or safe_vus)
        iterations_count = int(iters.get("count", 0) or 0)
        iterations_rate = round(float(iters.get("rate", 0.0) or 0.0), 2)
        recv_bytes = int(data_recv.get("count", 0) or 0)
        recv_bps = round(float(data_recv.get("rate", 0.0) or 0.0), 2)
        sent_bytes = int(data_sent.get("count", 0) or 0)
        sent_bps = round(float(data_sent.get("rate", 0.0) or 0.0), 2)

        for u_idx, url in enumerate(urls):
            u_reqs_val = metrics_data.get(f"url_{u_idx}_reqs", {}).get("values") or {}
            u_fail_val = metrics_data.get(f"url_{u_idx}_failed", {}).get("values") or {}
            u_dur_val = metrics_data.get(f"url_{u_idx}_duration", {}).get("values") or {}
            u_429_val = metrics_data.get(f"url_{u_idx}_429", {}).get("values") or {}

            has_per_url = "count" in u_reqs_val or "avg" in u_dur_val
            if has_per_url and len(urls) > 1:
                u_total = int(u_reqs_val.get("count", 0) or 0)
                u_rps = round(u_total / max(1, effective_duration), 2)
                u_p95 = round(float(u_dur_val.get("p(95)", 0.0) or 0.0), 2)
                u_avg = round(float(u_dur_val.get("avg", 0.0) or 0.0), 2)
                u_err = round(float(u_fail_val.get("rate", 0.0) or 0.0) * 100.0, 2)
                u_429 = int(u_429_val.get("count", 0) or 0)
                u_pass = u_total > 0 and u_err < 15.0 and u_p95 < 2000.0 and (u_idx > 0 or breaking_point_step is None)
            else:
                u_total = total_reqs
                u_rps = rps
                u_p95 = p95_ms
                u_avg = avg_ms
                u_err = err_rate_pct
                u_429 = count_429
                u_pass = thresholds_passed and breaking_point_step is None

            metric_entry = {
                "endpoint": url,
                "vus": safe_vus,
                "vus_max": vus_max,
                "k6_steps": safe_steps,
                "duration_seconds": effective_duration,
                "total_requests": u_total,
                "rps": u_rps,
                "iterations": iterations_count if u_idx == 0 else u_total,
                "iterations_per_sec": iterations_rate if u_idx == 0 else u_rps,
                "data_received_bytes": recv_bytes if u_idx == 0 else 0,
                "data_received_rate_bps": recv_bps if u_idx == 0 else 0.0,
                "data_sent_bytes": sent_bytes if u_idx == 0 else 0,
                "data_sent_rate_bps": sent_bps if u_idx == 0 else 0.0,
                "p95_latency_ms": u_p95,
                "avg_latency_ms": u_avg,
                "error_rate_percent": u_err,
                "rate_limited_429_count": u_429,
                "thresholds_passed": u_pass,
                "max_safe_vus": max_safe_vus,
                "breaking_point_step": breaking_point_step if u_idx == 0 else None,
                "breaking_point_vus": breaking_point_vus if u_idx == 0 else None,
                "breaking_reason": breaking_reason if u_idx == 0 else None,
                "step_breakdown": step_breakdown if u_idx == 0 else [],
                "timings": timings if u_idx == 0 else {},
            }
            result.metrics.append(metric_entry)

        if breaking_point_step is not None:
            bp_row = next((s for s in step_breakdown if s["step"] == breaking_point_step), {})
            is_down = bp_row.get("status") == "DOWN"
            result.findings.append(
                {
                    "source_tool": "k6",
                    "category": "Performance / Availability Breaking Point",
                    "severity": "HIGH" if is_down else "MEDIUM",
                    "title": f"Service {bp_row.get('status', 'DEGRADED')} at Step {breaking_point_step}/{safe_steps} ({breaking_point_vus} concurrent VUs)",
                    "endpoint": urls[0],
                    "parameter": None,
                    "description": (
                        f"During {safe_steps}-step ramp toward {safe_vus} VUs, the target degraded/failed starting at Step {breaking_point_step}/{safe_steps} "
                        f"({breaking_point_vus} concurrent users): {breaking_reason}. Maximum stable capacity observed before breakdown: {max_safe_vus} VUs."
                    ),
                    "remediation": (
                        "Scale worker processes/connection pools, optimize bottleneck queries above the breaking-point concurrency threshold, "
                        "and implement backpressure or graceful HTTP 429 rate-limiting."
                    ),
                    "evidence": {
                        "max_vus_target": safe_vus,
                        "k6_steps": safe_steps,
                        "breaking_point_step": breaking_point_step,
                        "breaking_point_vus": breaking_point_vus,
                        "max_safe_vus": max_safe_vus,
                        "breaking_reason": breaking_reason,
                        "step_snapshot": bp_row,
                    },
                    "raw_tool_output": stdout[-1500:],
                }
            )
        elif total_reqs > 0 and (not thresholds_passed or err_rate_pct >= 10.0 or p95_ms >= 2000.0):
            severity = "HIGH" if err_rate_pct >= 25.0 else "MEDIUM"
            result.findings.append(
                {
                    "source_tool": "k6",
                    "category": "Performance / Availability Under Load",
                    "severity": severity,
                    "title": f"Performance threshold degraded (p95={p95_ms}ms, errors={err_rate_pct}%)",
                    "endpoint": urls[0],
                    "parameter": None,
                    "description": f"Under {safe_vus} VUs across {safe_steps} steps ({effective_duration}s), load testing recorded p95 latency {p95_ms}ms and {err_rate_pct}% failed requests ({count_429} HTTP 429).",
                    "remediation": "Optimize slow database queries, enable caching/connection pooling, and configure graceful rate-limiting (HTTP 429) with Retry-After headers.",
                    "evidence": {
                        "vus": safe_vus,
                        "vus_max": vus_max,
                        "k6_steps": safe_steps,
                        "rps": rps,
                        "p95_latency_ms": p95_ms,
                        "error_rate_percent": err_rate_pct,
                        "rate_limited_429_count": count_429,
                    },
                    "raw_tool_output": stdout[-1500:],
                }
            )

        await self.emit_log(
            "INFO",
            f"Load test finished: {total_reqs} reqs, {rps} req/s, p95={p95_ms}ms, err={err_rate_pct}%"
            + (f", breaking_point=Step {breaking_point_step}/{safe_steps} ({breaking_point_vus} VUs)" if breaking_point_step else ", all steps healthy"),
        )
        return result

    async def _execute(
        self,
        mode: str,
        service_url: str,
        runner_token: str,
        script_js: str,
        timeout_seconds: int,
        stages: list[dict[str, int]] | None = None,
        gomaxprocs: int = 2,
    ) -> dict[str, Any]:
        if mode == "mock":
            stage_list = stages or [{"step": 1, "target_vus": 15, "duration_seconds": 15}]
            max_vu = max(s["target_vus"] for s in stage_list)
            total_dur = sum(s["duration_seconds"] for s in stage_list)
            total_reqs = 0
            mock_metrics: dict[str, Any] = {
                "data_received": {"values": {"count": 245760, "rate": 24576.0}},
                "data_sent": {"values": {"count": 18432, "rate": 1843.2}},
                "vus_max": {"values": {"value": max_vu, "min": 1, "max": max_vu}},
                "http_req_blocked": {"values": {"avg": 1.1, "min": 0.01, "med": 0.02, "max": 12.4, "p(90)": 0.1, "p(95)": 0.2}},
                "http_req_connecting": {"values": {"avg": 0.6, "min": 0.0, "med": 0.0, "max": 8.2, "p(90)": 0.0, "p(95)": 0.0}},
                "http_req_duration": {"values": {"avg": 45.0, "min": 12.0, "med": 39.0, "max": 140.0, "p(90)": 85.0, "p(95)": 110.0}},
                "http_req_receiving": {"values": {"avg": 2.4, "min": 0.1, "med": 1.8, "max": 15.0, "p(90)": 5.2, "p(95)": 7.1}},
                "http_req_sending": {"values": {"avg": 0.05, "min": 0.01, "med": 0.04, "max": 0.5, "p(90)": 0.08, "p(95)": 0.1}},
                "http_req_tls_handshaking": {"values": {"avg": 0.0, "min": 0.0, "med": 0.0, "max": 0.0, "p(90)": 0.0, "p(95)": 0.0}},
                "http_req_waiting": {"values": {"avg": 42.55, "min": 11.2, "med": 37.0, "max": 130.0, "p(90)": 80.0, "p(95)": 102.0}},
                "iteration_duration": {"values": {"avg": 246.0, "min": 212.0, "med": 240.0, "max": 345.0, "p(90)": 286.0, "p(95)": 312.0}},
                "http_req_failed": {"values": {"rate": 0.0}},
                "rate_limited_429": {"values": {"count": 0}},
            }
            for s in stage_list:
                idx = s["step"]
                s_reqs = max(5, s["target_vus"] * s["duration_seconds"])
                total_reqs += s_reqs
                s_avg = round(32.0 + idx * 3.5, 2)
                s_p95 = round(65.0 + idx * 6.0, 2)
                mock_metrics[f"step_{idx}_reqs"] = {"values": {"count": s_reqs}}
                mock_metrics[f"step_{idx}_errors"] = {"values": {"count": 0}}
                mock_metrics[f"step_{idx}_failed"] = {"values": {"rate": 0.0}}
                mock_metrics[f"step_{idx}_duration"] = {"values": {"avg": s_avg, "p(95)": s_p95}}

            mock_metrics["http_reqs"] = {"values": {"count": total_reqs, "rate": round(total_reqs / max(1, total_dur), 2)}}
            mock_metrics["iterations"] = {"values": {"count": total_reqs, "rate": round(total_reqs / max(1, total_dur), 2)}}
            return {
                "exit_code": 0,
                "stdout": "load test mock step-ramp execution finished",
                "stderr": "",
                "summary": {"metrics": mock_metrics},
            }

        if mode == "local":
            tmp_dir = Path(tempfile.mkdtemp(prefix="aisec_k6_local_"))
            proc: asyncio.subprocess.Process | None = None
            try:
                # The script embeds auth headers, so it goes over stdin and never touches disk.
                summary_path = tmp_dir / "summary.json"
                k6_env = os.environ.copy()
                k6_env["GOMAXPROCS"] = str(max(1, gomaxprocs))
                proc = await asyncio.create_subprocess_exec(
                    "k6",
                    "run",
                    "--no-color",
                    "--summary-export",
                    str(summary_path),
                    "-",
                    env=k6_env,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                try:
                    out_b, err_b = await asyncio.wait_for(
                        proc.communicate(script_js.encode("utf-8")), timeout=timeout_seconds
                    )
                except asyncio.TimeoutError:
                    proc.kill()
                    await proc.wait()
                    return {"exit_code": -1, "stdout": "", "stderr": "k6 execution timed out", "summary": {}}
                except asyncio.CancelledError:
                    proc.kill()
                    await proc.wait()
                    raise
                summary_data = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.exists() else {}
                return {
                    "exit_code": proc.returncode if proc.returncode is not None else -1,
                    "stdout": out_b.decode("utf-8", errors="replace"),
                    "stderr": err_b.decode("utf-8", errors="replace"),
                    "summary": summary_data,
                }
            except FileNotFoundError:
                return {"exit_code": -1, "stdout": "", "stderr": "Local k6 binary not installed", "summary": {}}
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)

        try:
            async with httpx.AsyncClient(timeout=float(timeout_seconds + 20)) as client:
                resp = await client.post(
                    f"{service_url.rstrip('/')}/run/k6",
                    json={
                        "script_js": script_js,
                        "timeout_seconds": timeout_seconds,
                        "gomaxprocs": max(1, gomaxprocs),
                    },
                    headers={"X-Runner-Token": runner_token},
                )
                resp.raise_for_status()
                return resp.json()
        except Exception as exc:
            return {"exit_code": -1, "stdout": "", "stderr": f"Runner service unavailable: {exc}", "summary": {}}
