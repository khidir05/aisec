"""AI Report Builder: grounds LLM output strictly in verified UnifiedReportSchema data."""

from __future__ import annotations

import json
from typing import Any

from app.ai.provider import AIProvider, AIProviderError
from app.core.security import LogRedactor
from app.schemas.finding import PretestReportConfigSchema, UnifiedReportSchema

SECTION_LABELS = {
    "id": {
        "executive_summary": "Ringkasan Eksekutif",
        "scope_and_methodology": "Ruang Lingkup & Metodologi Pengujian",
        "vulnerability_findings": "Temuan Kerentanan Keamanan",
        "performance_metrics": "Analisis Performa & Beban (k6)",
        "remediation_plan": "Rencana Perbaikan Prioritas",
    },
    "en": {
        "executive_summary": "Executive Summary",
        "scope_and_methodology": "Scope & Testing Methodology",
        "vulnerability_findings": "Security Vulnerability Findings",
        "performance_metrics": "Performance & Load Analysis (k6)",
        "remediation_plan": "Prioritized Remediation Plan",
    },
}


class ReportBuilder:
    """Converts UnifiedReportSchema into a structured Markdown report via AI (with deterministic fallback)."""

    def __init__(self, redactor: LogRedactor) -> None:
        self.redactor = redactor

    async def build_markdown(
        self,
        report: UnifiedReportSchema,
        config: PretestReportConfigSchema,
    ) -> tuple[str, bool]:
        """Returns (markdown_text, used_ai_endpoint)."""
        lang = "en" if config.language.lower().startswith("en") else "id"
        labels = SECTION_LABELS[lang]
        ordered_sections = [labels.get(s, s) for s in config.sections]

        safe_payload: dict[str, Any] = self.redactor.redact_obj(report.model_dump(mode="json"))
        # Trim large snippets to keep prompt compact & fast for local LLMs
        safe_payload["endpoints"] = safe_payload.get("endpoints", [])[:40]
        for ep in safe_payload["endpoints"]:
            ep["response_snippet"] = str(ep.get("response_snippet", ""))[:200]
        for f in safe_payload.get("findings", []):
            f["raw_tool_output"] = str(f.get("raw_tool_output", ""))[:400]

        if lang == "en":
            system_prompt = (
                "You are a senior application security engineer writing a formal security & performance assessment report. "
                "STRICT GROUNDING RULE: Reference ONLY findings, endpoints, status codes, and metrics present in the provided JSON. "
                "Do NOT invent vulnerabilities, CVEs, or numbers. Respect ***REDACTED*** markers and never reconstruct secrets."
            )
            user_prompt = (
                f"Generate a well-structured Markdown report in English with these exact sections in order:\n"
                f"{', '.join(ordered_sections)}\n\n"
                f"Scan JSON data:\n```json\n{json.dumps(safe_payload, indent=2)}\n```"
            )
        else:
            system_prompt = (
                "Anda adalah senior application security engineer yang menyusun laporan audit keamanan dan performa resmi. "
                "ATURAN KETAT ANTI-HALUSINASI: Hanya rujuk temuan, endpoint, status code, dan metrik yang benar-benar ada di data JSON terlampir. "
                "DILARANG mengarang kerentanan, CVE, atau angka baru. Pertahankan marker ***REDACTED***."
            )
            user_prompt = (
                f"Susun laporan Markdown terstruktur dalam Bahasa Indonesia dengan urutan bagian berikut:\n"
                f"{', '.join(ordered_sections)}\n\n"
                f"Data JSON hasil scan:\n```json\n{json.dumps(safe_payload, indent=2)}\n```"
            )

        provider = AIProvider(
            base_url=config.ai.base_url,
            api_key=config.ai.api_key,
            model=config.ai.model,
            temperature=config.ai.temperature,
        )

        try:
            md = await provider.generate_markdown(system_prompt, user_prompt)
            return self.redactor.redact_text(md), True
        except AIProviderError as exc:
            fallback = self._deterministic_fallback(safe_payload, ordered_sections, lang, str(exc))
            return self.redactor.redact_text(fallback), False

    @staticmethod
    def _deterministic_fallback(
        data: dict[str, Any],
        sections: list[str],
        lang: str,
        ai_note: str,
    ) -> str:
        summary = data.get("summary", {})
        findings = data.get("findings", [])
        metrics = data.get("performance_metrics", [])
        is_en = lang == "en"

        lines = [
            f"# {'aisec Security & Performance Report' if is_en else 'Laporan Keamanan & Performa aisec'}",
            "",
            f"- **Scan ID**: `{data.get('scan_id')}`",
            f"- **Target**: `{data.get('target')}`",
            f"- **Generated At**: `{data.get('generated_at')}`",
            f"- **Note**: {'AI endpoint unavailable, generated deterministic grounded report' if is_en else 'Endpoint AI tidak terjangkau, laporan disusun otomatis dari data scan terverifikasi'} (`{ai_note}`)",
            "",
        ]

        if sections:
            lines.append(f"## {sections[0]}")
        else:
            lines.append("## Executive Summary" if is_en else "## Ringkasan Eksekutif")

        lines.extend(
            [
                "",
                f"| {'Severity' if is_en else 'Tingkat'} | {'Count' if is_en else 'Jumlah'} |",
                "|---|---|",
                f"| CRITICAL | {summary.get('critical', 0)} |",
                f"| HIGH | {summary.get('high', 0)} |",
                f"| MEDIUM | {summary.get('medium', 0)} |",
                f"| LOW | {summary.get('low', 0)} |",
                f"| INFO | {summary.get('info', 0)} |",
                "",
                f"- **Total Endpoints Discovered**: {summary.get('total_endpoints', 0)}",
                f"- **sqlmap Candidates**: {summary.get('sqlmap_candidates', 0)}",
                f"- **Performance Score**: `{summary.get('performance_score', 'unknown')}`",
                "",
                f"## {'Security Vulnerability Findings' if is_en else 'Temuan Kerentanan Keamanan'}",
                "",
            ]
        )

        if not findings:
            lines.append("No vulnerabilities recorded." if is_en else "Tidak ada temuan kerentanan yang tercatat.")
        else:
            for f in findings:
                lines.extend(
                    [
                        f"### [{f.get('id')}] {f.get('title')} ({f.get('severity')})",
                        f"- **Tool**: `{f.get('source_tool')}` | **Category**: {f.get('category')}",
                        f"- **Endpoint**: `{f.get('endpoint')}`" + (f" | **Parameter**: `{f.get('parameter')}`" if f.get("parameter") else ""),
                        f"- **Description**: {f.get('description')}",
                        f"- **Remediation**: {f.get('remediation')}",
                        "",
                    ]
                )

        lines.extend(["", f"## {'Performance & Load Metrics (k6)' if is_en else 'Metrik Performa & Beban (k6)'}", ""])
        if not metrics:
            lines.append("No k6 metrics recorded." if is_en else "Belum ada metrik k6 yang tercatat.")
        else:
            lines.extend(
                [
                    "| Endpoint | Max VUs | Steps | Max Safe VUs | Breaking Point | RPS | p95 (ms) | Error % | Thresholds |",
                    "|---|---|---|---|---|---|---|---|---|",
                ]
            )
            for m in metrics:
                bp_label = (
                    f"Step {m.get('breaking_point_step')}/{m.get('k6_steps', 1)} @ {m.get('breaking_point_vus')} VUs"
                    if m.get("breaking_point_step")
                    else ("None (Healthy)" if is_en else "Tidak ada (Stabil)")
                )
                lines.append(
                    f"| `{m.get('endpoint')}` | {m.get('vus')} | {m.get('k6_steps', 1)} | {m.get('max_safe_vus', m.get('vus'))} | {bp_label} | {m.get('rps')} | {m.get('p95_latency_ms')} | {m.get('error_rate_percent')}% | {'PASS' if m.get('thresholds_passed') else 'FAIL'} |"
                )
            for m in metrics:
                steps_rows = m.get("step_breakdown") or []
                if steps_rows:
                    lines.extend(
                        [
                            "",
                            f"### {'Step-by-Step Load Ladder' if is_en else 'Rincian Beban Bertahap'}: `{m.get('endpoint')}`",
                            "",
                            "| Step | Target VUs | Requests | RPS | Avg (ms) | p95 (ms) | Error % | Status |",
                            "|---|---|---|---|---|---|---|---|",
                        ]
                    )
                    for sr in steps_rows:
                        lines.append(
                            f"| {sr.get('step')}/{sr.get('total_steps')} | {sr.get('target_vus')} | {sr.get('requests')} | {sr.get('rps')} | {sr.get('avg_latency_ms')} | {sr.get('p95_latency_ms')} | {sr.get('error_rate_percent')}% | {sr.get('status')} |"
                        )

        return "\n".join(lines)
