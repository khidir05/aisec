# Product Concept

## 1. Vision & Problem Statement

Modern web applications, SPAs, and APIs are shipped rapidly, yet security validation and load testing remain fragmented across disconnected CLI tools and proxy GUIs. Teams typically run one tool for crawling, another for SQL injection probing, another for load testing, and then manually copy raw terminal logs into reports for stakeholders.

**aisec** unifies these capabilities into a single, **self-hosted, white-labeled Web + Docker platform** that automates discovery, respects authentication boundaries via an interactive pause-and-resume secret flow, benchmarks performance under concurrent load, and turns verified telemetry into structured audit documents.

## 2. Target Users

- **Full-Stack & Backend Developers**: Validate local, staging, or containerized web applications before production release without manually wiring multiple CLI scanners.
- **QA & Performance Engineers**: Inspect endpoint discovery, replay requests, and evaluate `p90`/`p95` latency, throughput, bandwidth, and rate-limiting (`HTTP 429`) alongside security checks.
- **AppSec & DevSecOps Teams**: Run repeatable, scope-restricted assessments inside private infrastructure while keeping sensitive credentials and findings on-premises.

## 3. Core Product Pillars

1. **Automated 6-Stage Workflow**
   - Every scan follows a predictable, observable lifecycle (`Start Testing` -> `Process Testing` -> `Inputing Crucial Key` -> `Process Testing (Continue)` -> `Show Reporting` -> `Export Reporting Into Document`).
2. **Logic-Driven Routing (`LogicRouter`)**
   - Instead of blindly blasting every URL, `aisec` inspects Phase 1 responses to distinguish static assets from parameterized data endpoints (`GET` queries and form/JSON payloads) and pauses automatically when authentication walls appear.
3. **Zero-Leak Crucial Key Handling**
   - Protected apps cannot be deeply tested without credentials, yet secrets must never pollute logs, databases, or external LLM prompts.
   - `aisec` solves this with explicit **Ephemeral** (memory/Redis TTL with forced post-scan wipe) vs. **Persistent** (`AES-256-GCM` encrypted) storage modes paired with automatic `LogRedactor` (`***REDACTED***`) masking and Rust `zeroize` memory scrubbing.
4. **Unified DevTools Inspection Workbench**
   - Engineers inspect findings, Site Map endpoints, raw headers/snippets, load percentiles, and console logs in one browser-native DevTools interface—complete with built-in **Repeater**, **Decoder** (Base64/URL/Hex), and **Comparer** tools.
5. **Grounded AI Document Export (Cloud or Local)**
   - Pre-test report configuration lets users pick any OpenAI-compatible endpoint (Cloud APIs or local host models via Ollama, LM Studio, or vLLM), output language (`EN`/`ID`), document sections, and export format (`.md`, `.pdf`, `.docx`).
   - Strict grounding instructions ensure the AI summarizes only verified scan findings and metrics without inventing vulnerabilities.
6. **Self-Hosted First & Collision-Free Distribution**
   - Runs completely inside Docker with uncommon default ports (`174xx`) and supports one-line installation using pre-built container images (no source code required on target servers) or local `Dockerfile` builds.
