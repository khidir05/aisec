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
        await self.emit_log("INFO", f"Running Grafana k6 load/spike test (VUs={safe_vus}, duration={safe_duration}s) on {len(urls)} endpoint(s)...")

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

        if stderr and exec_out.get("exit_code", 0) not in (0, 99):  # k6 returns 99 when thresholds fail
            result.errors.append(f"k6 error: {stderr[:300]}")
            await self.emit_log("WARN", f"k6 runner notice: {stderr[:200]}")

        summary = exec_out.get("summary") or {}
        metrics_data = summary.get("metrics", {})
        http_reqs = metrics_data.get("http_reqs", {}).get("values", {})
        http_dur = metrics_data.get("http_req_duration", {}).get("values", {})
        http_failed = metrics_data.get("http_req_failed", {}).get("values", {})
        rl_429 = metrics_data.get("rate_limited_429", {}).get("values", {})

        total_reqs = int(http_reqs.get("count", 0) or 0)
        rps = round(float(http_reqs.get("rate", 0.0) or 0.0), 2)
        p95_ms = round(float(http_dur.get("p(95)", 0.0) or 0.0), 2)
        avg_ms = round(float(http_dur.get("avg", 0.0) or 0.0), 2)
        err_rate_pct = round(float(http_failed.get("rate", 0.0) or 0.0) * 100.0, 2)
        count_429 = int(rl_429.get("count", 0) or 0)
        thresholds_passed = exec_out.get("exit_code", 0) == 0

        for url in urls:
            metric_entry = {
                "endpoint": url,
                "vus": safe_vus,
                "duration_seconds": safe_duration,
                "total_requests": total_reqs,
                "rps": rps,
                "p95_latency_ms": p95_ms,
                "avg_latency_ms": avg_ms,
                "error_rate_percent": err_rate_pct,
                "rate_limited_429_count": count_429,
                "thresholds_passed": thresholds_passed,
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
                    "description": f"Under {safe_vus} VUs over {safe_duration}s, k6 recorded p95 latency {p95_ms}ms and {err_rate_pct}% failed requests ({count_429} HTTP 429).",
                    "remediation": "Optimize slow database queries, enable caching/connection pooling, and configure graceful rate-limiting (HTTP 429) with Retry-After headers.",
                    "evidence": {
                        "vus": safe_vus,
                        "rps": rps,
                        "p95_latency_ms": p95_ms,
                        "error_rate_percent": err_rate_pct,
                        "rate_limited_429_count": count_429,
                    },
                    "raw_tool_output": stdout[-1500:],
                }
            )

        await self.emit_log("INFO", f"k6 finished: {total_reqs} reqs, {rps} req/s, p95={p95_ms}ms, err={err_rate_pct}%.")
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
                "stdout": "k6 mock execution finished",
                "stderr": "",
                "summary": {
                    "metrics": {
                        "http_reqs": {"values": {"count": 120, "rate": 12.0}},
                        "http_req_duration": {"values": {"avg": 45.0, "p(95)": 110.0}},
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
