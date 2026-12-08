# aisec UI Design Direction

- **Product**: Self-hosted automated security & performance testing workbench.
- **Dials**: `ENERGY 1 / RHYTHM 2 / MOTION 1` (calm technical precision, subtle hierarchy variation between summary metrics and inspector panes, hover/tab transitions only).
- **Palette**:
  - Neutral surfaces (light `#F8FAFC` / `#FFFFFF` and dark `#090D12` / `#11161E`) with crisp 1px borders.
  - Primary Accent: `#B91C1C` (crimson red, hover `#991B1B`, subtle `#FEE2E2`) aligned with the `aisec` shield logo (`7.png` in light mode, `8.png` in dark mode).
  - Functional Severity Colors (used exclusively for finding severity & HTTP status indicators): Critical `#DC2626`, High `#EA580C`, Medium `#D97706`, Low `#2563EB`.
- **Typography**: `IBM Plex Sans` / system sans for UI clarity and `JetBrains Mono` / monospace strictly for URLs, HTTP headers, payloads, and console logs.
- **Themes**: Working Light (`7.png` logo) and Dark (`8.png` logo) mode toggle persisted in `localStorage`.
