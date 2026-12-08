"""sqlmap runner: executes bounded SQL injection checks on LogicRouter-selected data endpoints."""

from __future__ import annotations

import re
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

PARAM_RE = re.compile(r"Parameter:\s*([^\r\n]+)", re.IGNORECASE)
TYPE_RE = re.compile(r"Type:\s*([^\r\n]+)", re.IGNORECASE)
DBMS_RE = re.compile(r"back-end DBMS:\s*([^\r\n]+)", re.IGNORECASE)


class SqlmapRunner(BaseRunner):
    tool_name = "sqlmap"

    def __init__(self, redactor: LogRedactor, log_sink: LogSink | None = None) -> None:
        super().__init__(redactor, log_sink)

    async def run(
        self,
        scope_guard: ScopeGuard,
        targets: list[dict[str, Any]],
        auth_headers: dict[str, str] | None = None,
        cookie: str | None = None,
        risk: int = 1,
        level: int = 1,
    ) -> RunnerResult:
        result = RunnerResult(source_tool=self.tool_name)
        settings = get_settings()
        safe_risk, safe_level = scope_guard.clamp_sqlmap_params(risk, level)

        if not targets:
            await self.emit_log("INFO", "No GET-data / parameterized endpoints queued for sqlmap.")
            return result

        for target in targets:
            url = target.get("url", "")
            method = target.get("method", "GET").upper()
            data = target.get("request_body") or None
            if not scope_guard.is_url_in_scope(url):
                continue

            await self.emit_log("INFO", f"Running sqlmap (risk={safe_risk}, level={safe_level}) on {method} {url}")

            payload = {
                "target_url": url,
                "method": method,
                "headers": auth_headers or {},
                "cookie": cookie,
                "data": data,
                "risk": safe_risk,
                "level": safe_level,
                "timeout_seconds": 90,
                "redact": self.redactor.enabled,
            }

            exec_out = await self._execute(settings.RUNNER_MODE, settings.RUNNER_SERVICE_URL, settings.AISEC_RUNNER_TOKEN, payload)
            stdout = self.redactor.redact_text(exec_out.get("stdout", ""))
            stderr = self.redactor.redact_text(exec_out.get("stderr", ""))
            result.raw_output += f"\n--- {method} {url} ---\n{stdout}"

            if stderr and exec_out.get("exit_code", 0) != 0:
                result.errors.append(f"sqlmap ({url}): {stderr[:300]}")
                await self.emit_log("WARN", f"sqlmap warning on {url}: {stderr[:200]}")

            parsed_findings = self._parse_sqlmap_output(url, method, stdout)
            if parsed_findings:
                await self.emit_log("WARN", f"sqlmap detected {len(parsed_findings)} SQL injection issue(s) on {url}")
                result.findings.extend(parsed_findings)
            else:
                await self.emit_log("INFO", f"sqlmap finished on {url}: no SQL injection identified.")

        return result

    async def _execute(self, mode: str, service_url: str, runner_token: str, payload: dict[str, Any]) -> dict[str, Any]:
        if mode == "mock":
            return {"exit_code": 0, "stdout": "[INFO] testing completed (mock mode)", "stderr": ""}

        if mode == "local":
            tmp_dir = Path(tempfile.mkdtemp(prefix="aisec_sqlmap_local_"))
            try:
                cmd = [
                    "sqlmap",
                    "-u",
                    payload["target_url"],
                    "--batch",
                    "--disable-coloring",
                    "--risk",
                    str(payload["risk"]),
                    "--level",
                    str(payload["level"]),
                    "--output-dir",
                    str(tmp_dir),
                ]
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=payload["timeout_seconds"], check=False)
                return {"exit_code": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
            except FileNotFoundError:
                return {"exit_code": -1, "stdout": "", "stderr": "Local sqlmap binary not installed"}
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)

        # Default: remote runners container
        try:
            async with httpx.AsyncClient(timeout=120.0) as client:
                resp = await client.post(
                    f"{service_url.rstrip('/')}/run/sqlmap",
                    json=payload,
                    headers={"X-Runner-Token": runner_token},
                )
                resp.raise_for_status()
                return resp.json()
        except Exception as exc:
            return {"exit_code": -1, "stdout": "", "stderr": f"Runner service unavailable: {exc}"}

    def _parse_sqlmap_output(self, url: str, method: str, stdout: str) -> list[dict[str, Any]]:
        if "is vulnerable" not in stdout.lower() and "identified the following injection point" not in stdout.lower():
            return []

        params = PARAM_RE.findall(stdout)
        types = TYPE_RE.findall(stdout)
        dbms_matches = DBMS_RE.findall(stdout)

        param_name = params[0].strip() if params else "query_param"
        inj_types = ", ".join(t.strip() for t in types[:4]) if types else "SQL Injection"
        dbms = dbms_matches[0].strip() if dbms_matches else "Unknown DBMS"

        return [
            self.redactor.redact_obj(
                {
                    "source_tool": "sqlmap",
                    "category": "SQL Injection",
                    "severity": "CRITICAL",
                    "title": f"SQL Injection on {param_name}",
                    "endpoint": f"{method} {url}",
                    "parameter": param_name,
                    "description": f"sqlmap confirmed injectable parameter '{param_name}' ({inj_types}) targeting {dbms}.",
                    "remediation": "Use parameterized queries / prepared statements and strict input validation; never concatenate untrusted input into SQL.",
                    "evidence": {
                        "injection_types": types[:4],
                        "dbms": dbms,
                    },
                    "raw_tool_output": stdout[-2000:],
                }
            )
        ]
