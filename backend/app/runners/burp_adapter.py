"""Burp Suite adapter: parses imported HAR / Burp XML exports and optional Burp REST API."""

from __future__ import annotations

import base64
import json
import xml.etree.ElementTree as ET
from typing import Any

import httpx

from app.core.config import get_settings
from app.core.scope_guard import ScopeGuard
from app.core.security import LogRedactor
from app.runners.base_runner import BaseRunner, LogSink, RunnerResult


def _map_burp_severity(raw: str | None) -> str:
    val = (raw or "info").strip().lower()
    if val in {"critical"}:
        return "CRITICAL"
    if val in {"high"}:
        return "HIGH"
    if val in {"medium"}:
        return "MEDIUM"
    if val in {"low"}:
        return "LOW"
    return "INFO"


class BurpAdapter(BaseRunner):
    tool_name = "burp"

    def __init__(self, redactor: LogRedactor, log_sink: LogSink | None = None) -> None:
        super().__init__(redactor, log_sink)

    @staticmethod
    def parse_har(har_content: str, scope_guard: ScopeGuard, redactor: LogRedactor) -> tuple[list[dict[str, Any]], list[str]]:
        endpoints: list[dict[str, Any]] = []
        errors: list[str] = []
        try:
            data = json.loads(har_content)
        except json.JSONDecodeError as exc:
            return [], [f"Invalid HAR JSON: {exc}"]

        entries = data.get("log", {}).get("entries", [])
        for entry in entries[:250]:
            req = entry.get("request", {})
            resp = entry.get("response", {})
            url = req.get("url", "")
            if not url or not scope_guard.is_url_in_scope(url):
                continue

            req_headers = {h.get("name", ""): h.get("value", "") for h in req.get("headers", []) if h.get("name")}
            resp_headers = {h.get("name", ""): h.get("value", "") for h in resp.get("headers", []) if h.get("name")}
            req_body = req.get("postData", {}).get("text", "")
            resp_text = resp.get("content", {}).get("text", "")[:800]

            endpoints.append(
                redactor.redact_obj(
                    {
                        "source_tool": "burp",
                        "method": req.get("method", "GET").upper(),
                        "url": url,
                        "status_code": int(resp.get("status", 0) or 0),
                        "latency_ms": int(entry.get("time", 0) or 0),
                        "request_headers": req_headers,
                        "request_body": req_body,
                        "response_headers": resp_headers,
                        "response_snippet": resp_text,
                        "tags": ["burp_import"],
                    }
                )
            )
        return endpoints, errors

    @staticmethod
    def parse_burp_xml(xml_content: str, scope_guard: ScopeGuard, redactor: LogRedactor) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
        endpoints: list[dict[str, Any]] = []
        findings: list[dict[str, Any]] = []
        errors: list[str] = []
        try:
            root = ET.fromstring(xml_content)
        except ET.ParseError as exc:
            return [], [], [f"Invalid Burp XML: {exc}"]

        # Parse <item> entries (Burp Proxy history export)
        for item in root.findall(".//item")[:250]:
            url = (item.findtext("url") or "").strip()
            if not url or not scope_guard.is_url_in_scope(url):
                continue
            method = (item.findtext("method") or "GET").strip().upper()
            status_text = (item.findtext("status") or "0").strip()
            status_code = int(status_text) if status_text.isdigit() else 0

            req_elem = item.find("request")
            req_raw = (req_elem.text or "") if req_elem is not None else ""
            if req_elem is not None and req_elem.attrib.get("base64") == "true" and req_raw:
                try:
                    req_raw = base64.b64decode(req_raw).decode("utf-8", errors="replace")
                except Exception:
                    pass

            resp_elem = item.find("response")
            resp_raw = (resp_elem.text or "") if resp_elem is not None else ""
            if resp_elem is not None and resp_elem.attrib.get("base64") == "true" and resp_raw:
                try:
                    resp_raw = base64.b64decode(resp_raw).decode("utf-8", errors="replace")
                except Exception:
                    pass

            endpoints.append(
                redactor.redact_obj(
                    {
                        "source_tool": "burp",
                        "method": method,
                        "url": url,
                        "status_code": status_code,
                        "latency_ms": 0,
                        "request_headers": {},
                        "request_body": req_raw[:1000],
                        "response_headers": {},
                        "response_snippet": resp_raw[:800],
                        "tags": ["burp_import"],
                    }
                )
            )

        # Parse <issue> entries (Burp Scanner XML report)
        for issue in root.findall(".//issue")[:200]:
            host = (issue.findtext("host") or "").strip()
            path = (issue.findtext("path") or "").strip()
            full_url = f"{host.rstrip('/')}/{path.lstrip('/')}" if host else path
            if full_url and not full_url.startswith("http"):
                full_url = f"https://{full_url}"
            if full_url and not scope_guard.is_url_in_scope(full_url):
                continue

            findings.append(
                redactor.redact_obj(
                    {
                        "source_tool": "burp",
                        "category": (issue.findtext("name") or "Burp Issue").strip(),
                        "severity": _map_burp_severity(issue.findtext("severity")),
                        "title": (issue.findtext("name") or "Burp Finding").strip(),
                        "endpoint": full_url or scope_guard.target_url,
                        "parameter": (issue.findtext("location") or "").strip() or None,
                        "description": (issue.findtext("issueBackground") or issue.findtext("issueDetail") or "").strip()[:1500],
                        "remediation": (issue.findtext("remediationBackground") or "").strip()[:1000],
                        "evidence": {"confidence": (issue.findtext("confidence") or "").strip()},
                        "raw_tool_output": (issue.findtext("issueDetail") or "").strip()[:2000],
                    }
                )
            )

        return endpoints, findings, errors

    async def run(
        self,
        scope_guard: ScopeGuard,
        har_content: str | None = None,
        xml_content: str | None = None,
    ) -> RunnerResult:
        result = RunnerResult(source_tool=self.tool_name)
        settings = get_settings()

        if (har_content or xml_content) and settings.RUNNER_MODE == "remote" and settings.ENVIRONMENT != "test":
            try:
                async with httpx.AsyncClient(timeout=20.0) as client:
                    resp = await client.post(
                        f"{settings.RUNNER_SERVICE_URL.rstrip('/')}/parse/traffic",
                        json={
                            "allowed_scopes": scope_guard.allowed_scopes,
                            "har_content": har_content,
                            "xml_content": xml_content,
                            "secrets": [],
                            "redact": self.redactor.enabled,
                        },
                        headers={"X-Runner-Token": settings.AISEC_RUNNER_TOKEN},
                    )
                    if resp.status_code == 200:
                        data = resp.json()
                        result.endpoints.extend(self.redactor.redact_obj(data.get("endpoints", [])))
                        result.findings.extend(self.redactor.redact_obj(data.get("findings", [])))
                        result.errors.extend([self.redactor.redact_text(e) for e in data.get("errors", [])])
                        await self.emit_log("INFO", f"Parsed {len(result.endpoints)} endpoints via Rust traffic parser.")
                        return result
            except Exception as exc:
                await self.emit_log("WARN", f"Rust traffic parser unavailable ({exc}); using Python parser.")

        if har_content:
            await self.emit_log("INFO", "Importing HAR traffic into BurpAdapter...")
            eps, errs = self.parse_har(har_content, scope_guard, self.redactor)
            result.endpoints.extend(eps)
            result.errors.extend(errs)
            await self.emit_log("INFO", f"Imported {len(eps)} in-scope endpoints from HAR.")

        if xml_content:
            await self.emit_log("INFO", "Importing Burp XML traffic/issues...")
            eps, finds, errs = self.parse_burp_xml(xml_content, scope_guard, self.redactor)
            result.endpoints.extend(eps)
            result.findings.extend(finds)
            result.errors.extend(errs)
            await self.emit_log("INFO", f"Imported {len(eps)} endpoints and {len(finds)} findings from Burp XML.")

        if settings.BURP_API_URL:
            try:
                headers = {"Authorization": settings.BURP_API_KEY} if settings.BURP_API_KEY else {}
                async with httpx.AsyncClient(timeout=10.0) as client:
                    resp = await client.get(f"{settings.BURP_API_URL.rstrip('/')}/v0.1/knowledge_base", headers=headers)
                    await self.emit_log("INFO", f"Burp REST API probe responded with HTTP {resp.status_code}")
            except Exception as exc:
                await self.emit_log("WARN", f"Configured Burp REST API unreachable: {exc}")

        return result
