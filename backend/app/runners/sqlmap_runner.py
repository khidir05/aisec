"""Hybrid Rust + Python SQL & Parameter Injection Runner covering GET, POST, PUT, PATCH, DELETE."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx

from app.core.config import get_settings
from app.core.cpu_guard import CpuGovernor
from app.core.scope_guard import ScopeGuard
from app.core.security import LogRedactor
from app.runners.base_runner import BaseRunner, LogSink, RunnerResult

def write_sqlmap_config(directory: Path, payload: dict[str, Any]) -> Path:
    """Write the target and its credentials to a 0600 sqlmap config file so none of it reaches argv."""

    def one_line(value: Any) -> str:
        return re.sub(r"[\r\n]+", " ", str(value))

    def block(lines: list[str]) -> str:
        return "\n ".join(lines)  # indented lines continue the value in sqlmap's INI parser

    request = [f"method = {one_line(payload.get('method', 'GET')).upper()}"]
    if payload.get("data"):
        request.append(f"data = {block(str(payload['data']).splitlines())}")
    if payload.get("cookie"):
        request.append(f"cookie = {one_line(payload['cookie'])}")
    headers = [
        f"{one_line(k)}: {one_line(v)}"
        for k, v in (payload.get("headers") or {}).items()
        if str(k).lower() != "cookie"
    ]
    if headers:
        request.append(f"headers = {block(headers)}")

    path = directory / "request.ini"
    content = "\n".join(["[Target]", f"url = {one_line(payload['target_url'])}", "[Request]", *request, ""])
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as fh:
        fh.write(content)
    return path


PARAM_RE = re.compile(r"Parameter:\s*([^\r\n]+)", re.IGNORECASE)
TYPE_RE = re.compile(r"Type:\s*([^\r\n]+)", re.IGNORECASE)
DBMS_RE = re.compile(r"back-end DBMS:\s*([^\r\n]+)", re.IGNORECASE)
SQL_ERROR_RE = re.compile(
    r"(you have an error in your sql syntax|sqlite3\.operationalerror|pg::syntaxerror|ora-\d{5}|unclosed quotation mark after the character string|sqlstate\[\w+\])",
    re.IGNORECASE,
)
STACK_TRACE_RE = re.compile(
    r"(traceback \(most recent call last\):|fatal error:.* on line \d+|exception in thread [\"']\w+[\"'])",
    re.IGNORECASE,
)


def extract_local_inject_vectors(target: dict[str, Any], payload: str) -> list[dict[str, str]]:
    """Build mutated HTTP vectors across query string, JSON body, form body, and numeric/ID path segments."""
    vectors: list[dict[str, str]] = []
    method = str(target.get("method", "GET")).upper()
    url = str(target.get("url", ""))
    body = str(target.get("request_body") or "")
    req_headers = {str(k).lower(): str(v) for k, v in (target.get("request_headers") or {}).items()}
    base_ct = req_headers.get("content-type", "")

    parsed = urlparse(url)
    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    for idx, (k, v) in enumerate(query_pairs[:8]):
        mutated_pairs = [(pk, f"{pv}{payload}" if j == idx else pv) for j, (pk, pv) in enumerate(query_pairs)]
        mutated_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", urlencode(mutated_pairs), ""))
        vectors.append({"method": method, "url": mutated_url, "body": body, "content_type": base_ct, "param": f"query:{k}"})

    stripped = body.strip()
    if stripped and (stripped.startswith("{") or "json" in base_ct.lower()):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                for k, v in list(obj.items())[:8]:
                    if isinstance(v, (str, int, float, bool)):
                        mutated_obj = dict(obj)
                        mutated_obj[k] = f"{v}{payload}"
                        vectors.append(
                            {
                                "method": method,
                                "url": url,
                                "body": json.dumps(mutated_obj),
                                "content_type": "application/json",
                                "param": f"json:{k}",
                            }
                        )
        except Exception:
            pass
    elif stripped and "=" in stripped:
        form_pairs = parse_qsl(stripped, keep_blank_values=True)
        for idx, (k, v) in enumerate(form_pairs[:8]):
            mutated_form = [(fk, f"{fv}{payload}" if j == idx else fv) for j, (fk, fv) in enumerate(form_pairs)]
            vectors.append(
                {
                    "method": method,
                    "url": url,
                    "body": urlencode(mutated_form),
                    "content_type": "application/x-www-form-urlencoded",
                    "param": f"form:{k}",
                }
            )

    if not vectors:
        segs = [s for s in parsed.path.split("/") if s]
        for idx in range(len(segs) - 1, -1, -1):
            seg = segs[idx]
            if seg.isdigit() or (len(segs) >= 2 and len(seg) <= 36 and "." not in seg):
                mutated_segs = list(segs)
                mutated_segs[idx] = f"{seg}{payload}"
                mutated_path = "/" + "/".join(mutated_segs)
                mutated_url = urlunparse((parsed.scheme, parsed.netloc, mutated_path, "", parsed.query, ""))
                vectors.append({"method": method, "url": mutated_url, "body": body, "content_type": base_ct, "param": f"path_segment:{seg}"})
                break

    return vectors


class SqlmapRunner(BaseRunner):
    tool_name = "sqlmap"

    def __init__(self, redactor: LogRedactor, log_sink: LogSink | None = None, max_cpu_percent: int | None = None) -> None:
        super().__init__(redactor, log_sink)
        pct = max_cpu_percent if max_cpu_percent is not None else get_settings().AISEC_MAX_CPU_PERCENT
        self.cpu_governor = CpuGovernor(max_cpu_percent=pct)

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

        in_scope_targets = [t for t in targets if scope_guard.is_url_in_scope(t.get("url", ""))]
        if not in_scope_targets:
            await self.emit_log("INFO", "No GET/POST/PUT/PATCH/DELETE injection candidates queued.")
            return result

        # Stage 1: Fast Concurrent Injection Engine (Rust /run/inject-fast in remote mode, async httpx in local mode)
        fast_findings = await self._run_fast_inject_stage(
            mode=settings.RUNNER_MODE,
            service_url=settings.RUNNER_SERVICE_URL,
            runner_token=settings.AISEC_RUNNER_TOKEN,
            scope_guard=scope_guard,
            targets=in_scope_targets,
            auth_headers=auth_headers,
            cookie=cookie,
            result=result,
        )
        seen_findings: set[tuple[str, str | None]] = set()
        for ff in fast_findings:
            seen_findings.add((str(ff.get("endpoint", "")), ff.get("parameter")))
            result.findings.append(self.redactor.redact_obj(ff))

        # Prioritize targets flagged by Stage 1 first before deep sqlmap confirmation
        flagged_endpoints = {str(ff.get("endpoint", "")) for ff in fast_findings}
        ordered_targets = sorted(
            in_scope_targets,
            key=lambda t: (0 if f"{str(t.get('method', 'GET')).upper()} {t.get('url', '')}" in flagged_endpoints else 1),
        )

        # Stage 2: Deep sqlmap verification (supports GET, POST, PUT, PATCH, DELETE + JSON/form bodies)
        for target in ordered_targets:
            await self.cpu_governor.pace()
            url = target.get("url", "")
            method = str(target.get("method", "GET")).upper()
            data = target.get("request_body") or None
            req_headers = dict(auth_headers or {})
            for hk, hv in (target.get("request_headers") or {}).items():
                if str(hk).lower() == "content-type" and hk not in req_headers:
                    req_headers[str(hk)] = str(hv)

            await self.emit_log("INFO", f"Running sqlmap (risk={safe_risk}, level={safe_level}) on {method} {url}")

            payload = {
                "target_url": url,
                "method": method,
                "headers": req_headers,
                "cookie": cookie,
                "data": data,
                "risk": safe_risk,
                "level": safe_level,
                "timeout_seconds": 90,
                "redact": self.redactor.enabled,
            }
            if scope_guard.rate_limiter:
                rps = scope_guard.rate_limiter.rps
                payload["delay_seconds"] = 1.0 / rps
                payload["timeout_seconds"] = min(300, 90 + 200 // rps)

            exec_out = await self._execute(settings.RUNNER_MODE, settings.RUNNER_SERVICE_URL, settings.AISEC_RUNNER_TOKEN, payload)
            stdout = self.redactor.redact_text(exec_out.get("stdout", ""))
            stderr = self.redactor.redact_text(exec_out.get("stderr", ""))
            result.raw_output += f"\n--- {method} {url} ---\n{stdout}"

            if stderr and exec_out.get("exit_code", 0) != 0:
                result.errors.append(f"sqlmap ({method} {url}): {stderr[:300]}")
                await self.emit_log("WARN", f"sqlmap warning on {method} {url}: {stderr[:200]}")

            parsed_findings = self._parse_sqlmap_output(url, method, stdout)
            if parsed_findings:
                await self.emit_log("WARN", f"sqlmap confirmed {len(parsed_findings)} SQL injection issue(s) on {method} {url}")
                for pf in parsed_findings:
                    dedup_k = (str(pf.get("endpoint", "")), pf.get("parameter"))
                    if dedup_k not in seen_findings:
                        seen_findings.add(dedup_k)
                        result.findings.append(pf)
            else:
                await self.emit_log("INFO", f"sqlmap finished on {method} {url}: no SQL injection identified.")

        return result

    async def _run_fast_inject_stage(
        self,
        mode: str,
        service_url: str,
        runner_token: str,
        scope_guard: ScopeGuard,
        targets: list[dict[str, Any]],
        auth_headers: dict[str, str] | None,
        cookie: str | None,
        result: RunnerResult,
    ) -> list[dict[str, Any]]:
        if mode == "mock":
            for t in targets[:10]:
                await self.emit_log("INFO", f"[INJECT] {str(t.get('method', 'GET')).upper()} {t.get('url', '')} (mock fast-inject check)")
            return []

        if mode == "remote":
            rps = scope_guard.rate_limiter.rps if scope_guard.rate_limiter else None
            # Paced probing takes longer: allow for ~48 requests per target at the configured rate.
            timeout = 90.0 + (len(targets[:100]) * 48 / rps if rps else 0)
            try:
                async with httpx.AsyncClient(timeout=timeout) as client:
                    resp = await client.post(
                        f"{service_url.rstrip('/')}/run/inject-fast",
                        json={
                            "allowed_scopes": scope_guard.allowed_scopes,
                            "targets": [
                                {
                                    "method": str(t.get("method", "GET")).upper(),
                                    "url": t.get("url", ""),
                                    "request_body": str(t.get("request_body") or ""),
                                    "request_headers": {str(k): str(v) for k, v in (t.get("request_headers") or {}).items()},
                                }
                                for t in targets
                            ],
                            "headers": auth_headers or {},
                            "cookie": cookie,
                            "concurrency": 12,
                            "rate_limit_rps": rps,
                            "redact": self.redactor.enabled,
                        },
                        headers={"X-Runner-Token": runner_token},
                    )
                    resp.raise_for_status()
                    data = resp.json()
                    for log_line in (data.get("access_logs") or [])[:80]:
                        await self.emit_log("INFO", log_line)
                    for err in data.get("errors") or []:
                        result.errors.append(self.redactor.redact_text(str(err)))
                    findings = list(data.get("findings") or [])
                    await self.emit_log(
                        "WARN" if findings else "INFO",
                        f"Rust fast injection probed {data.get('tested_targets', 0)} target(s) ({data.get('probes_sent', 0)} probes, {len(findings)} finding(s)).",
                    )
                    return findings
            except Exception as exc:
                await self.emit_log("WARN", f"Rust /run/inject-fast unavailable ({exc}); falling back to async Python fast injector.")

        return await self._run_python_fast_inject(targets, auth_headers, cookie, result, scope_guard)

    async def _run_python_fast_inject(
        self,
        targets: list[dict[str, Any]],
        auth_headers: dict[str, str] | None,
        cookie: str | None,
        result: RunnerResult,
        scope_guard: ScopeGuard | None = None,
    ) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        headers = dict(auth_headers or {})
        if cookie and "Cookie" not in headers and "cookie" not in headers:
            headers["Cookie"] = cookie

        sem = asyncio.Semaphore(8)

        async def send(client: httpx.AsyncClient, *args: Any, **kwargs: Any) -> httpx.Response:
            if scope_guard:
                await scope_guard.throttle()
            return await client.request(*args, **kwargs)

        async def probe_target(client: httpx.AsyncClient, t: dict[str, Any]) -> None:
            method = str(t.get("method", "GET")).upper()
            url = str(t.get("url", ""))
            body = str(t.get("request_body") or "")
            t_headers = dict(headers)
            for hk, hv in (t.get("request_headers") or {}).items():
                if str(hk).lower() not in {k.lower() for k in t_headers}:
                    t_headers[str(hk)] = str(hv)

            async with sem:
                try:
                    base_resp = await send(
                        client,
                        method,
                        url,
                        content=body.encode("utf-8") if body and method != "GET" else None,
                        headers=t_headers,
                    )
                    base_status = base_resp.status_code
                    base_len = len(base_resp.text or "")
                except Exception as exc:
                    result.errors.append(f"Fast inject baseline failed on {method} {url}: {exc}")
                    return

                v_q = extract_local_inject_vectors(t, "'")
                v_dq = extract_local_inject_vectors(t, '"')
                v_true = extract_local_inject_vectors(t, "' OR '1'='1")
                v_false = extract_local_inject_vectors(t, "' AND '1'='2")

                for idx, vq in enumerate(v_q):
                    param_label = vq["param"]
                    await self.emit_log("INFO", f"[INJECT] {method} {url} (vector={param_label})")
                    detected: tuple[str, str, str] | None = None

                    for p_lbl, vec in [("'", vq), ('"', v_dq[idx])]:
                        try:
                            vh = dict(t_headers)
                            if vec["content_type"]:
                                vh["Content-Type"] = vec["content_type"]
                            pr = await send(
                                client,
                                vec["method"],
                                vec["url"],
                                content=vec["body"].encode("utf-8") if vec["body"] and vec["method"] != "GET" else None,
                                headers=vh,
                            )
                            txt = pr.text or ""
                            m_sql = SQL_ERROR_RE.search(txt)
                            if m_sql:
                                detected = (
                                    "CRITICAL",
                                    f"SQL Injection error signature ({m_sql.group(1)}) on {param_label}",
                                    f"Payload {p_lbl} returned HTTP {pr.status_code} matching SQL error '{m_sql.group(1)}'",
                                )
                                break
                            if STACK_TRACE_RE.search(txt) or (base_status < 500 and pr.status_code >= 500):
                                detected = (
                                    "HIGH",
                                    f"Server-side injection/error anomaly on {param_label}",
                                    f"Payload {p_lbl} caused HTTP {pr.status_code} (baseline HTTP {base_status})",
                                )
                                break
                        except Exception:
                            pass

                    if detected is None:
                        try:
                            vt, vf = v_true[idx], v_false[idx]
                            ht = dict(t_headers)
                            hf = dict(t_headers)
                            if vt["content_type"]:
                                ht["Content-Type"] = vt["content_type"]
                            if vf["content_type"]:
                                hf["Content-Type"] = vf["content_type"]
                            rt, rf = await asyncio.gather(
                                send(client, vt["method"], vt["url"], content=vt["body"].encode("utf-8") if vt["body"] and vt["method"] != "GET" else None, headers=ht),
                                send(client, vf["method"], vf["url"], content=vf["body"].encode("utf-8") if vf["body"] and vf["method"] != "GET" else None, headers=hf),
                            )
                            len_diff = abs(len(rt.text or "") - len(rf.text or ""))
                            if base_status < 500 and (rt.status_code != rf.status_code or len_diff > max(80, base_len // 5)):
                                detected = (
                                    "HIGH",
                                    f"Boolean-based injection differential on {param_label}",
                                    f"True payload returned HTTP {rt.status_code} ({len(rt.text or '')}B) vs False payload HTTP {rf.status_code} ({len(rf.text or '')}B)",
                                )
                        except Exception:
                            pass

                    if detected:
                        sev, title, detail = detected
                        await self.emit_log("WARN", f"[INJECT] {sev} on {method} {url} ({param_label}): {title}")
                        findings.append(
                            {
                                "source_tool": "rust-inject",
                                "category": "SQL Injection",
                                "severity": sev,
                                "title": title,
                                "endpoint": f"{method} {url}",
                                "parameter": param_label,
                                "description": f"Concurrent injector detected injectable behavior on {method} {url} ({param_label}).",
                                "remediation": "Use parameterized queries / prepared statements for all query, JSON/form body, and path ID inputs.",
                                "evidence": {"engine": "async-fast-inject", "detail": detail},
                                "raw_tool_output": detail,
                            }
                        )

        async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
            await asyncio.gather(*(probe_target(client, t) for t in targets[:40]))

        return findings

    async def _execute(self, mode: str, service_url: str, runner_token: str, payload: dict[str, Any]) -> dict[str, Any]:
        if mode == "mock":
            return {"exit_code": 0, "stdout": "[INFO] testing completed (mock mode)", "stderr": ""}

        if mode == "local":
            tmp_dir = Path(tempfile.mkdtemp(prefix="aisec_sqlmap_local_"))
            opt_sqlmap = Path("/opt/sqlmap/sqlmap.py")
            sqlmap_exec = ["python3", str(opt_sqlmap)] if opt_sqlmap.exists() else ["sqlmap"]
            try:
                cmd = [
                    *sqlmap_exec,
                    "-c",
                    str(write_sqlmap_config(tmp_dir, payload)),
                    "--batch",
                    "--disable-coloring",
                    "--risk",
                    str(payload["risk"]),
                    "--level",
                    str(payload["level"]),
                    "--output-dir",
                    str(tmp_dir),
                ]
                if payload.get("delay_seconds"):
                    cmd.extend(["--delay", f"{payload['delay_seconds']:.3f}", "--threads", "1"])

                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                try:
                    out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=payload["timeout_seconds"])
                except asyncio.TimeoutError:
                    proc.kill()
                    await proc.wait()
                    return {"exit_code": -1, "stdout": "", "stderr": "sqlmap execution timed out"}
                except asyncio.CancelledError:
                    proc.kill()
                    await proc.wait()
                    raise
                return {
                    "exit_code": proc.returncode if proc.returncode is not None else -1,
                    "stdout": out_b.decode("utf-8", errors="replace"),
                    "stderr": err_b.decode("utf-8", errors="replace"),
                }
            except FileNotFoundError:
                return {"exit_code": -1, "stdout": "", "stderr": "Local sqlmap binary not installed"}
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)

        # Default: remote runners container
        try:
            async with httpx.AsyncClient(timeout=payload["timeout_seconds"] + 30.0) as client:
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
