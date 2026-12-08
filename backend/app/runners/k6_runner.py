"""Grafana k6 runner: generates load/spike/rate-limit JS scripts and parses metrics."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import httpx

from app.core.config import get_settings
from app.core.scope_guard import ScopeGuard
from app.core.security import LogRedactor
from app.runners.base_runner import BaseRunner, LogSink, RunnerResult


def build_k6_script(
    endpoints: list[str],
    vus: int,
    duration_seconds: int,
    auth_headers: dict[str, str] | None = None,
) -> str:
    """Build a Grafana k6 script with ramp-up, spike, thresholds, and 429 rate-limit tracking."""
    ramp = max(2, duration_seconds // 4)
    steady = max(3, duration_seconds // 2)
    down = max(2, duration_seconds - ramp - steady)
    spike_vus = max(vus, int(vus * 1.3))

    headers_json = json.dumps(auth_headers or {})
    urls_json = json.dumps(endpoints)

    return f"""import http from 'k6/http';
import {{ check, sleep }} from 'k6';
import {{ Counter }} from 'k6/metrics';

const rateLimited429 = new Counter('rate_limited_429');
const TARGET_URLS = {urls_json};
const CUSTOM_HEADERS = {headers_json};

export const options = {{
  summaryTrendStats: ['avg', 'min', 'med', 'max', 'p(90)', 'p(95)'],
  stages: [
    {{ duration: '{ramp}s', target: {vus} }},
    {{ duration: '{steady}s', target: {spike_vus} }},
    {{ duration: '{down}s', target: 0 }},
  ],
  thresholds: {{
    http_req_duration: ['p(95)<2000'],
    http_req_failed: ['rate<0.15'],
  }},
}};

export default function () {{
  for (const url of TARGET_URLS) {{
    const res = http.get(url, {{ headers: CUSTOM_HEADERS }});
    if (res.status === 429) {{
      rateLimited429.add(1);
    }}
    check(res, {{
      'status is < 500': (r) => r.status < 500,
    }});
  }}
  sleep(0.2);
}}
"""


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
    ) -> RunnerResult:
        result = RunnerResult(source_tool=self.tool_name)
        settings = get_settings()

        safe_vus, safe_duration = scope_guard.clamp_k6_params(vus, duration_seconds)
        urls = [t["url"] for t in targets if scope_guard.is_url_in_scope(t.get("url", ""))]
        if not urls:
            urls = [scope_guard.target_url]

        script_js = build_k6_script(urls, safe_vus, safe_duration, auth_headers=auth_headers)
        await self.emit_log("INFO", f"Running Load & Stress Test (VUs={safe_vus}, duration={safe_duration}s) on {len(urls)} endpoint(s)...")
        for load_url in urls[:20]:
            await self.emit_log("INFO", f"[LOAD] GET {load_url} (vus={safe_vus}, duration={safe_duration}s)")

        exec_out = await self._execute(
            settings.RUNNER_MODE,
            settings.RUNNER_SERVICE_URL,
            settings.AISEC_RUNNER_TOKEN,
            script_js,
            safe_duration + 30,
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
        err_rate_pct = round(float(http_failed.get("rate", 0.0) or 0.0) * 100.0, 2)
        count_429 = int(rl_429.get("count", 0) or 0)
        thresholds_passed = exec_out.get("exit_code", 0) == 0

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

        vus_max = int(vus_max_val.get("max") or vus_max_val.get("value") or max(safe_vus, int(safe_vus * 1.3)))
        iterations_count = int(iters.get("count", 0) or 0)
        iterations_rate = round(float(iters.get("rate", 0.0) or 0.0), 2)
        recv_bytes = int(data_recv.get("count", 0) or 0)
        recv_bps = round(float(data_recv.get("rate", 0.0) or 0.0), 2)
        sent_bytes = int(data_sent.get("count", 0) or 0)
        sent_bps = round(float(data_sent.get("rate", 0.0) or 0.0), 2)

        for url in urls:
            metric_entry = {
                "endpoint": url,
                "vus": safe_vus,
                "vus_max": vus_max,
                "duration_seconds": safe_duration,
                "total_requests": total_reqs,
                "rps": rps,
                "iterations": iterations_count,
                "iterations_per_sec": iterations_rate,
                "data_received_bytes": recv_bytes,
                "data_received_rate_bps": recv_bps,
                "data_sent_bytes": sent_bytes,
                "data_sent_rate_bps": sent_bps,
                "p95_latency_ms": p95_ms,
                "avg_latency_ms": avg_ms,
                "error_rate_percent": err_rate_pct,
                "rate_limited_429_count": count_429,
                "thresholds_passed": thresholds_passed,
                "timings": timings,
            }
            result.metrics.append(metric_entry)

        if total_reqs > 0 and (not thresholds_passed or err_rate_pct >= 10.0 or p95_ms >= 2000.0):
            severity = "HIGH" if err_rate_pct >= 25.0 else "MEDIUM"
            result.findings.append(
                {
                    "source_tool": "k6",
                    "category": "Performance / Availability Under Load",
                    "severity": severity,
                    "title": f"Performance threshold degraded (p95={p95_ms}ms, errors={err_rate_pct}%)",
                    "endpoint": urls[0],
                    "parameter": None,
                    "description": f"Under {safe_vus} VUs over {safe_duration}s, load testing recorded p95 latency {p95_ms}ms and {err_rate_pct}% failed requests ({count_429} HTTP 429).",
                    "remediation": "Optimize slow database queries, enable caching/connection pooling, and configure graceful rate-limiting (HTTP 429) with Retry-After headers.",
                    "evidence": {
                        "vus": safe_vus,
                        "vus_max": vus_max,
                        "rps": rps,
                        "p95_latency_ms": p95_ms,
                        "error_rate_percent": err_rate_pct,
                        "rate_limited_429_count": count_429,
                    },
                    "raw_tool_output": stdout[-1500:],
                }
            )

        await self.emit_log("INFO", f"Load test finished: {total_reqs} reqs, {rps} req/s, p95={p95_ms}ms, err={err_rate_pct}%.")
        return result

    async def _execute(
        self,
        mode: str,
        service_url: str,
        runner_token: str,
        script_js: str,
        timeout_seconds: int,
    ) -> dict[str, Any]:
        if mode == "mock":
            return {
                "exit_code": 0,
                "stdout": "load test mock execution finished",
                "stderr": "",
                "summary": {
                    "metrics": {
                        "http_reqs": {"values": {"count": 120, "rate": 12.0}},
                        "iterations": {"values": {"count": 120, "rate": 12.0}},
                        "data_received": {"values": {"count": 245760, "rate": 24576.0}},
                        "data_sent": {"values": {"count": 18432, "rate": 1843.2}},
                        "vus_max": {"values": {"value": 15, "min": 1, "max": 15}},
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
                },
            }

        if mode == "local":
            tmp_dir = Path(tempfile.mkdtemp(prefix="aisec_k6_local_"))
            try:
                script_path = tmp_dir / "script.js"
                summary_path = tmp_dir / "summary.json"
                script_path.write_text(script_js, encoding="utf-8")
                proc = subprocess.run(
                    ["k6", "run", "--no-color", "--summary-export", str(summary_path), str(script_path)],
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                    check=False,
                )
                summary_data = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.exists() else {}
                return {"exit_code": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr, "summary": summary_data}
            except FileNotFoundError:
                return {"exit_code": -1, "stdout": "", "stderr": "Local k6 binary not installed", "summary": {}}
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)

        try:
            async with httpx.AsyncClient(timeout=float(timeout_seconds + 15)) as client:
                resp = await client.post(
                    f"{service_url.rstrip('/')}/run/k6",
                    json={"script_js": script_js, "timeout_seconds": timeout_seconds},
                    headers={"X-Runner-Token": runner_token},
                )
                resp.raise_for_status()
                return resp.json()
        except Exception as exc:
            return {"exit_code": -1, "stdout": "", "stderr": f"Runner service unavailable: {exc}", "summary": {}}
