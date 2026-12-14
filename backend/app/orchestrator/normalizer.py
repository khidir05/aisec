"""Normalizer: converts ZAP, Burp, sqlmap, and k6 outputs into the UnifiedReportSchema."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.core.security import LogRedactor, sanitize_pg_obj, sanitize_pg_text
from app.runners.crawler import canonicalize_url
from app.schemas.finding import (
    FindingSchema,
    NetworkEventSchema,
    PerformanceMetricSchema,
    ReportSummarySchema,
    Severity,
    UnifiedReportSchema,
)

SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}


class ReportNormalizer:
    """Aggregates raw findings, endpoints, metrics, and errors into one redacted schema."""

    def __init__(self, redactor: LogRedactor) -> None:
        self.redactor = redactor

    def build_unified_report(
        self,
        scan_id: str,
        target_url: str,
        raw_findings: list[dict[str, Any]],
        raw_endpoints: list[dict[str, Any]],
        raw_metrics: list[dict[str, Any]],
        errors: list[str],
        sqlmap_candidate_count: int = 0,
    ) -> UnifiedReportSchema:
        target_url = sanitize_pg_text(target_url)
        deduped_findings: list[FindingSchema] = []
        seen_finding_keys: set[tuple[str, str, str, str | None]] = set()

        sorted_raw = sorted(raw_findings, key=lambda f: SEVERITY_ORDER.get(str(f.get("severity", "INFO")).upper(), 4))
        for raw in sorted_raw:
            safe = sanitize_pg_obj(self.redactor.redact_obj(raw))
            sev_str = str(safe.get("severity", "INFO")).upper()
            if sev_str not in SEVERITY_ORDER:
                sev_str = "INFO"

            dedup_key = (
                str(safe.get("source_tool", "unknown")),
                str(safe.get("title", "Finding")),
                str(safe.get("endpoint", target_url)),
                safe.get("parameter"),
            )
            if dedup_key in seen_finding_keys:
                continue
            seen_finding_keys.add(dedup_key)

            code = f"F-{len(deduped_findings) + 1:03d}"
            deduped_findings.append(
                FindingSchema(
                    id=code,
                    source_tool=str(safe.get("source_tool", "unknown")),
                    category=str(safe.get("category", "General")),
                    severity=Severity(sev_str),
                    title=str(safe.get("title", "Security Finding")),
                    endpoint=str(safe.get("endpoint", target_url)),
                    parameter=safe.get("parameter"),
                    description=str(safe.get("description", "")),
                    remediation=str(safe.get("remediation", "")),
                    evidence=safe.get("evidence") or {},
                    raw_tool_output=str(safe.get("raw_tool_output", "")),
                )
            )

        endpoints_out: list[NetworkEventSchema] = []
        seen_ep_keys: set[tuple[str, str, int]] = set()
        for ep in raw_endpoints:
            safe_ep = sanitize_pg_obj(self.redactor.redact_obj(ep))
            method = str(safe_ep.get("method", "GET")).upper()
            url = str(safe_ep.get("url", target_url))
            status_code = int(safe_ep.get("status_code", 0) or 0)
            dedup_ep_key = (method, canonicalize_url(url) or url, status_code)
            if dedup_ep_key in seen_ep_keys:
                continue
            seen_ep_keys.add(dedup_ep_key)

            endpoints_out.append(
                NetworkEventSchema(
                    id=f"N-{len(endpoints_out) + 1:03d}",
                    source_tool=str(safe_ep.get("source_tool", "zap")),
                    method=method,
                    url=url,
                    status_code=status_code,
                    latency_ms=int(safe_ep.get("latency_ms", 0) or 0),
                    request_headers=safe_ep.get("request_headers") or {},
                    request_body=str(safe_ep.get("request_body", "")),
                    response_headers=safe_ep.get("response_headers") or {},
                    response_snippet=str(safe_ep.get("response_snippet", "")),
                    tags=list(safe_ep.get("tags") or []),
                )
            )

        metrics_out: list[PerformanceMetricSchema] = [
            PerformanceMetricSchema(**sanitize_pg_obj(self.redactor.redact_obj(m))) for m in raw_metrics
        ]

        counts = {s: 0 for s in SEVERITY_ORDER}
        for f in deduped_findings:
            counts[f.severity.value] += 1

        perf_score = "not_tested"
        if metrics_out:
            if all(m.total_requests == 0 for m in metrics_out):
                perf_score = "no_data"
            elif any(not m.thresholds_passed or m.error_rate_percent >= 10.0 for m in metrics_out):
                perf_score = "degraded_under_load"
            elif any(m.p95_latency_ms > 800 for m in metrics_out):
                perf_score = "moderate_latency"
            else:
                perf_score = "healthy"

        summary = ReportSummarySchema(
            critical=counts["CRITICAL"],
            high=counts["HIGH"],
            medium=counts["MEDIUM"],
            low=counts["LOW"],
            info=counts["INFO"],
            total_endpoints=len(endpoints_out),
            sqlmap_candidates=sqlmap_candidate_count,
            performance_score=perf_score,
        )

        safe_errors = [sanitize_pg_text(self.redactor.redact_text(str(e))) for e in errors]

        return UnifiedReportSchema(
            scan_id=scan_id,
            target=target_url,
            generated_at=datetime.now(timezone.utc),
            summary=summary,
            findings=deduped_findings,
            endpoints=endpoints_out,
            performance_metrics=metrics_out,
            errors=safe_errors,
        )
