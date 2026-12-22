# Frontend guide (Phase 10 SOC dashboard)

Next.js 16 (App Router) + React 19 + TypeScript + Tailwind CSS 4 + Lucide +
Recharts. The browser only ever talks to FastAPI (server components/services
and CSRF-protected BFF routes); it never connects to PostgreSQL, Wazuh or
Ubuntu directly, and holds no secrets (session JWT lives in an HttpOnly
cookie set by the BFF login route).

## Design system

Tokens live in `src/app/globals.css` (`@theme`, Tailwind v4):

| Token | Dark value | Use |
|---|---|---|
| `soc-bg` | `#0B1020` midnight navy | page background |
| `soc-panel` | `#151F35` | cards/panels (sidebar chrome `#11182B`) |
| `soc-raised` | `#1B2742` | raised surfaces |
| `soc-line` / `soc-line-strong` | `#263354` / `#35497A` | borders |
| `soc-accent` | `#3B82F6` electric blue | primary actions/links |
| `soc-violet` / `soc-cyan` | `#8B5CF6` / `#06B6D4` | gradient accents |
| `soc-green` / `soc-amber` / `soc-red` | `#10B981` / `#F59E0B` / `#EF4444` | success/warning/danger |

Severity colours are consistent everywhere: critical red, high orange,
medium yellow, low blue (see `components/badges.tsx`).

Light theme: the header toggle adds `html.light`, which overrides the same
tokens (persisted in `localStorage` as `air-theme`). Charts use fixed
palette colours readable on both themes.

## Layout

- `components/dashboard-shell.tsx` — collapsible desktop sidebar (persisted
  `air-sidebar-collapsed`), mobile drawer, footer.
- `components/sidebar.tsx` — sectioned nav filtered by the user's backend
  permissions (UI convenience only; FastAPI enforces RBAC).
- `components/header.tsx` — breadcrumbs, global search (IP → alerts filter,
  text → incident search), theme toggle, notification panel (pending
  approvals / expiring blocks / recent actions, fetched server-side in the
  dashboard layout), profile menu with sign-out.
- `components/navigation.ts` — single source for nav items + permissions.

## Reusable components

| Component | File | Purpose |
|---|---|---|
| `StatCard` | `stat-card.tsx` | Gradient icon tile + optional trend chip |
| `MetricCard` | `metric-card.tsx` | Compact KPI card (existing pages) |
| `ChartCard` | `chart-card.tsx` | Titled chart panel |
| `SeverityBadge` / `StatusBadge` | `badges.tsx` | Consistent severity/status pills |
| `AlertsTrendChart`, `SeverityDonut`, `CategoryBarChart`, `IncidentStatusDonut`, `ResponseActivityChart` | `charts.tsx` | Recharts views over real API data |
| `EmptyState`, `ErrorState`, `TableSkeleton` | `state-panels.tsx` | Loading/empty/error states |
| `ConfirmDialog` / `ConfirmButton` | `confirm-dialog.tsx` | Accessible confirmation modal |
| Page panels (forms/buttons) | `incident-panels.tsx`, `policy-panels.tsx`, `firewall-panels.tsx`, `response-panels.tsx` | Mutations via BFF with CSRF + refresh |

## Pages

| Route | Data (all via FastAPI) |
|---|---|
| `/overview` | `GET /dashboard/overview` (range 24h/7d/30d) + recent alerts/incidents + backend health |
| `/alerts` | Stored alerts with severity/category/IP/date filters; detail drawer incl. raw JSON |
| `/incidents`, `/incidents/{id}` | Incidents, statistics, assignment, notes, timeline, alert association |
| `/firewall` | Helper health/status/rules, blocked IPs, manual block/unblock (dry-run labelled) |
| `/policies`, `/policies/{id}` | Policy CRUD (admin), enable/disable, soft-delete, history, evaluate panel, approvals |
| `/response` | Response mode banner + admin mode controls, pending approvals, expiring blocks, recent actions |
| `/response-history` | All response actions with result-group filters + pagination |
| `/reports` | Phase 12 analytics: 24h/7d/30d/90d + custom-range, severity/category filters synchronized across KPIs/charts; backend CSV/PDF export (7 report types) and audit-backed history |
| `/audit-logs` | `GET /audit-logs` search/filter/pagination (admin, read-only) |
| `/system-health` | API/DB, Wazuh Manager/Indexer, SSH/UFW probes; Suricata/Nginx/CPU/memory/disk shown as Unknown (no probe exists) |
| `/settings` | Profile, theme, browser-local notification preferences, API/response-mode status (secrets never shown) |
| `/wazuh`, `/users` | Unchanged Phase 4/3 pages |
| `/notifications` | Own notification center: category/read/severity filters, mark read/read-all/delete, entity deep links, pagination (Phase 13) |
| `/ip-investigation` | Local-telemetry IP lookup: classification, counts, categories, alerts/incidents/responses, firewall status (Phase 11) |
| `/threat-intel` | Local/manual indicators: filters, create/edit/delete, sync-from-alerts (Phase 11) |

Incident detail (`/incidents/{id}`) additionally shows investigation progress,
evidence references with add/remove, response history for the incident, note
kinds with author/admin editing, and the merged audit+alert+response timeline.

## Data & mutation patterns

- Reads: server components call `src/services/*` (`fetchAsCurrentUser`),
  which forward the HttpOnly cookie to FastAPI server-to-server.
- Mutations: client panels call BFF routes under `src/app/api/**`, which
  enforce same-origin + CSRF double-submit, forward the session token, and
  whitelist exact upstream paths (`lib/*-proxy.ts`).
- Time filters use the `range` query param (`24|168|720` hours) on
  Overview; Reports (Phase 12) adds `2160` plus custom `start_time`/`end_time`
  (≤90 days, validated by the backend) and synchronized severity/category
  filters; pills are plain links so the pages stay server-rendered. Report
  exports stream through the CSRF-protected BFF (`lib/reports-proxy.ts`).
- Polling: pages are request-rendered (no WebSocket backend exists);
  lists refresh after mutations via `router.refresh()`. Adding WebSockets
  would require a new backend transport — intentionally not fabricated.

## Accessibility & responsiveness

- Mobile drawer navigation, collapsible desktop sidebar, tables scroll
  horizontally inside panels, `prefers-reduced-motion` disables pulse
  animation, focus-visible outlines on interactive elements, dialogs use
  `role="dialog"`/`aria-modal`, charts carry `role="img"` labels and their
  data is also present in tables/cards on each page.

## Environment

`NEXT_PUBLIC_API_URL` is not required by default (server-side calls use
`AIR_API_BASE_URL` or `http://127.0.0.1:8000`). Never place credentials in
any `NEXT_PUBLIC_*` variable.
