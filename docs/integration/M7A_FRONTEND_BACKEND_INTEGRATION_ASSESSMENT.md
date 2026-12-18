# RESILINET-SOC — Milestone 7A: Frontend & Backend Integration Assessment

**Date:** 2026-12-08  
**Mode:** Read-only Contract Discovery & Architectural Assessment (zero source, schema, migration, or dependency changes)  
**Frontend Inspected:** `C:\Users\navan\Downloads\Project--main.zip` (`Project--main/`, extracted read-only for inspection)  
**Backend Inspected:** `C:\Users\navan\OneDrive\Desktop\resilinet-soc`

---

## 1. Executive Summary

RESILINET-SOC currently comprises two independently verified halves that have **not yet been connected over HTTP or WebSockets**:

1. **Frontend (`Project--main`):** A React 18 + TypeScript + Vite SPA styled with Tailwind CSS, Radix UI, Recharts, and TanStack Table. It provides 8 routed pages under a persistent shell (`SocLayout`), consumes isolated static arrays via `useSocData()` (`src/hooks/use-soc-data.ts`) and `useGlobalSearch()` (`src/hooks/use-global-search.ts`), contains zero API/WebSocket/auth code, and assumes Phase 1 mock semantics (e.g., 4 threat severities excluding `info`, client-side telemetry alerts, static `"OPERATIONAL"` health, hardcoded SOC persona, and zero bilingual/evidence/approval UI).
2. **Backend (`C:\Users\navan\OneDrive\Desktop\resilinet-soc`):** FastAPI + SQLAlchemy 2.0 async backend completing Milestones 1–6B. While rich domain services exist internally for ingestion (`SecurityEventORM`), Evidence Map & Claim Validation, MITRE/Sigma/CVE/ChromaDB enrichment, Neo4j graph traversal, mathematical blast-radius scoring (`resilinet-baseline-v1.0`), deterministic policy/HITL approvals, verification, hash-chained audit logs, and conditional LangGraph reporting, **only 8 REST endpoints and 1 WebSocket route are actually mounted in HTTP routers**.

### Key Architectural Findings
- **Severe Endpoint Coverage Gap for Non-Incident Pages:** Only `/api/v1/health`, `/api/v1/health/ready`, 4 `/api/v1/incidents*` routes, 2 `/api/v1/reports*` routes, and `/ws/v1/events` exist in code. **Zero REST endpoints** exist for Overview KPIs/charts, Security Alerts/Events, Agents runtime metrics/traces, Network Topology/Blast-Radius visualization, Audit Logs, Runtime Settings, Login/Session issuance, or interactive HITL Approve/Reject/Rollback mutations.
- **Auth Fail-Closed (Backend Unusable Live Until Auth Provider Exists):** All `/api/v1/incidents*` and `/api/v1/reports*` routes depend on `get_current_principal`, which strictly requires `app.state.auth_provider` implementing `AuthProviderProtocol`. In `create_app()`, `app.state.auth_provider` is unset, so every secured endpoint deterministically returns `401 AUTHENTICATION_REQUIRED`, and forged identity headers (`X-User-Id`, `X-Role`, `X-Scope`) are explicitly rejected.
- **Unauthenticated WebSocket Security Gap & Partial Emission:** Conversely, `WS /ws/v1/events` calls `websocket.accept()` **without calling `get_current_principal`** and broadcasts across all tenants/scopes without `access_scope` or `authorized_incident_ids` filtering. Furthermore, **6 of 15** defined `WebSocketEventType` values—including all containment approval/execution/verification events—have **zero** emitters in the backend, and `WorkflowExecutionService` (`agents/runner.py`) suppresses Phase 1 per-agent events during DB transactions.
- **Critical Enum & Schema Incompatibilities:** Backend `SeverityLevel` includes `"info"` (which crashes frontend `SEVERITY_META[severity]` lookups); backend `Incident.status` (`open | investigating | contained | resolved | closed`) shares only 1 of 4 values with frontend `IncidentStatus` (`containment_active | investigating | escalated | mitigated`); backend confidences use `[0.0, 1.0]` vs frontend `0–100%`; and backend Evidence Map enforces strict epistemic separation (`observed_fact`, `inferred_correlation`, `contextual_knowledge`), which the frontend does not model yet.

**Recommendation:** Execute M7 in explicit staged sub-milestones—starting with backend auth/API prerequisites and WebSocket security before wiring live data cleanly behind an explicit `mock | live` provider boundary (`VITE_DATA_PROVIDER`). Do **not** mix mock and live telemetry or remove mock mode until all target pages have verified live endpoints.

---

## 2. Verified Frontend Architecture (`Project--main`)

### 2.1 Technology Stack & Configuration
- **Build & Runtime (`package.json`):**
  - Core: `react` `^18.3.1`, `react-dom` `^18.3.1`, `react-router-dom` `^6.28.0`, `typescript` `~5.6.2`, `vite` `^6.0.5` (`@vitejs/plugin-react` `^4.3.4`).
  - UI & Data Viz: Tailwind CSS `^3.4.17`, `tailwindcss-animate` `^1.0.7`, `@radix-ui/react-{dialog,dropdown-menu,select,separator,slot,tabs,tooltip}`, `@tanstack/react-table` `^8.20.6`, `recharts` `^2.15.0`, `lucide-react` `^0.469.0`, `class-variance-authority` `^0.7.1`, `clsx` `^2.1.1`, `tailwind-merge` `^2.6.0`.
  - **Notable Absences:** No `@tanstack/react-query`, no `axios`, no `zod`, no graph canvas library (`reactflow`/`cytoscape`), no testing framework (`vitest`), and no linter script in `package.json` (`scripts`: `dev`, `build`, `typecheck`, `preview`).
- **TypeScript (`tsconfig.json`, `tsconfig.app.json`, `tsconfig.node.json`):** Strict mode (`strict: true`, `noUnusedLocals`, `noUnusedParameters`, `noFallthroughCasesInSwitch`), path alias `@/* -> ./src/*`, `vite-env.d.ts` contains only `/// <reference types="vite/client" />` (zero custom `VITE_*` env declarations).
- **Vite (`vite.config.ts`):** Configures `@` alias only; **no `server.proxy` rules** exist for `/api` or `/ws`.
- **Tailwind (`tailwind.config.ts`, `src/index.css`):** `darkMode: ["class"]` (`<html lang="en" class="dark">` in `index.html`), custom `soc` palette (`black`, `surface`, `elevated`, `border`, `critical`, `high`, `medium`, `low`), shadcn `new-york` config (`components.json`).

### 2.2 Routing & Navigation (`src/App.tsx`, `src/layouts/SocLayout.tsx`)
`App.tsx` calls `useSocData()` once and passes `socState: SocOverviewState` down through `<Routes>`:

| Route | Component | Receives `socState` | Responsibilities |
| --- | --- | --- | --- |
| `/` | `OverviewPage` | Yes | 4 KPI cards, 2 Recharts charts (`1H/6H/24H/7D` events area chart + severity donut), alerts table (page size 6), active incidents panel (limit 4), AI agent list, network summary card, manual "Sync Telemetry" button |
| `/alerts` | `AlertsPage` | Yes | 3 summary counters (`critical`, `open`, `contained`) + full `AlertsDataTable` (page size 10) with client-side search, severity filter, status filter, sorting |
| `/incidents` | `IncidentsPage` | Yes | Client-side severity filter (`all`, `critical`, `high`, `medium`, `low`) over 2-column `IncidentCard` grid |
| `/investigation` | `InvestigationPage` | Yes | Reads `socState.incidents[0]`; renders incident header badges + **3 hardcoded investigation narrative boxes** + static `"Phase 2 Integration Scope"` placeholder card |
| `/agents` | `AgentsPage` | Yes | Responsive grid of `AgentStatusItem` cards for the 5 agents |
| `/topology` | `NetworkTopologyPage` | Yes | Single `NetworkSummaryCard` displaying asset breakdown counters + 5 flagged nodes |
| `/reports` | `ReportsAuditPage` | Yes | Single Shadcn `<Table>` rendering `socState.auditLogs` (`AUD-*`); **no incident report viewer, no EN/ML toggle, no Evidence Map panel** |
| `/settings` | `SettingsPage` | **No** | Static status cards (`"Mock Data (Phase 1)"`, `"Disabled in UI Phase 1"`, `"UTC (ISO-8601)"`, `"Neutral Black / Charcoal"`) |
| `*` | `<Navigate to="/" replace />` | — | Catch-all redirect |

### 2.3 Components, Hooks & Integration Seams
- **Layout Chrome:**
  - `SocLayout.tsx`: Combines `Sidebar` + `TopNavbar` + `<Outlet />`. Note: `<Outlet />` has no React Router `context`; `socState` is passed via JSX props in `App.tsx`.
  - `Sidebar.tsx`: Directly imports `SIDEBAR_NAVIGATION` (`src/mock-data/navigation.ts`), bypassing `socState`. Shows static footer pill `"Agent Mesh: 5/5 ONLINE"` and `"Phase 1 UI · Telemetry Mock Feed"`.
  - `TopNavbar.tsx`: Uses `useGlobalSearch()` (`Ctrl+K` shortcut), displays hardcoded `"SOC-CORE v1.0"`, hardcoded green `"OPERATIONAL"` health dropdown (`5 / 5 Active`, `Healthy`, plus `lastSyncedAt`), notification bell (`notifications`, `markNotificationRead`, `markAllNotificationsRead`), and hardcoded user dropdown (`A. Sharma / Aarav Sharma / Tier-3 SOC Lead / soc-lead@resilinet.local` with disabled `"Auth Enabled in Phase 2"` item).
- **Dashboard & Common Components:**
  - `MetricCard.tsx`: KPI card + `Skeleton` loading view.
  - `SecurityEventsChart.tsx`: Recharts `AreaChart` with client-side `Threats Focus` toggle & `1H/6H/24H/7D` buttons.
  - `ThreatSeverityChart.tsx`: Recharts `PieChart` donut displaying `SeverityDistributionItem[]`.
  - `AlertsDataTable.tsx`: `@tanstack/react-table` with client-side sorting, filtering, pagination (`pageSize`), `Skeleton`, and `EmptyState`.
  - `IncidentCard.tsx` / `ActiveIncidentsPanel.tsx`: Renders `Incident[]` cards + `Skeleton`.
  - `AgentStatusList.tsx` / `AgentStatusItem`: Renders `AiAgentInfo[]` + `Skeleton`.
  - `NetworkSummaryCard.tsx`: Renders `NetworkSecuritySummary` counters + `affectedNodes` list + `Skeleton`.
  - `SeverityBadge.tsx` / `StatusBadge.tsx`: Strict dictionary lookups (`SEVERITY_META`, `ALERT_STATUS_META`, `INCIDENT_STATUS_META`, `AGENT_STATUS_META`, `NODE_STATE_META` in `src/lib/severity.ts`). **No runtime fallback exists**—any unexpected enum string throws `TypeError` reading `.badgeClass` / `.label`.
  - `LoadingCard.tsx`, `EmptyState.tsx`, `SectionHeader.tsx`: Reusable UI primitives (`EmptyState` is used only in `AlertsDataTable`; `IncidentsPage`, `InvestigationPage`, `ReportsAuditPage`, and `AgentStatusList` lack empty-state guards).

### 2.4 Loading, Error, Empty, Refresh & Hardcoded State Audit
- **Simulated Loading/Refresh (`src/hooks/use-soc-data.ts`):**
  - `useSocData()` holds `timeRange` (`"24H"`), `isLoading` (`false` initial, `220ms` fake timeout on `timeRange` change), `lastSyncedAt` (initialized to hardcoded `"14:49:10 UTC"`, updated on `450ms` `setTimeout` inside `refreshTelemetry()`), and local React state for `notifications`.
- **Error Handling:** **Non-existent** across the entire frontend (`SocOverviewState` has no `error` field, no error boundary, no retry banners).
- **Critical Crash Vector on Empty Data:** `InvestigationPage.tsx:19` reads `const primaryIncident = socState.incidents[0];` and immediately dereferences `primaryIncident.id` (`line 34`) without checking `if (!primaryIncident)`. Empty live results would throw a fatal render exception.
- **Additional Hardcoded Strings/UI Claims:**
  - `Sidebar.tsx`: `badge: 27` (Alerts) and `badge: 4` (Incidents) from `MOCK_KPI_METRICS`; `"5/5 ONLINE"`.
  - `TopNavbar.tsx`: `"OPERATIONAL"`, `"5 / 5 Active"`, `"Healthy"`, `"A. Sharma"`, `"Auth Enabled in Phase 2"`.
  - `AlertsPage.tsx`: `"Complete mock alert telemetry dataset"`.
  - `InvestigationPage.tsx`: Three static paragraphs (`10.24.18.42`, `185.220.101.47:443`, `JA3 ... 97%`, `VLAN-18 egress socket`) unrelated to whichever `incidents[0]` is loaded.
  - `NetworkSummaryCard.tsx:95`: Hardcoded `"2 isolated · 2 at risk"` subtitle regardless of `summary.affectedNodes` state distribution (note: mock actually has `2 isolated`, `2 at risk`, `1 healthy`).

---

## 3. Verified Backend Architecture (`C:\Users\navan\OneDrive\Desktop\resilinet-soc`)

### 3.1 Application Entrypoint, Middleware & Error Envelope
- **Entrypoint (`src/resilinet_soc/main.py`):** `create_app()` initializes logging, stores `app.state.settings`, `app.state.event_bus = InMemoryEventBus()`, initializes async SQLAlchemy engine & session factory in `_lifespan`, and mounts:
  - `CorrelationContextMiddleware` (`src/resilinet_soc/api/middleware.py`): Validates inbound `X-Correlation-ID` (`^[a-zA-Z0-9._-]{4,128}$`) or generates a UUID4 hex, binds structlog context, and echoes `X-Correlation-ID` response header.
  - `CORSMiddleware` (`main.py:62-68`): `allow_origins=resolved_settings.app.cors_origins` (default `["http://localhost:5173", "http://127.0.0.1:5173"]`), `allow_credentials=True`, `allow_methods=["*"]`, `allow_headers=["*"]`.
  - `register_exception_handlers(app)` (`src/resilinet_soc/core/exceptions.py`): Standardizes ALL domain (`ResilinetError`), validation (`RequestValidationError` `422`), HTTP (`StarletteHTTPException`), and unhandled (`500`) errors into `ErrorResponse`:
    ```json
    {
      "success": false,
      "error": { "code": "...", "message": "...", "status_code": 401, "details": ... },
      "meta": { "timestamp": "...", "correlation_id": "..." }
    }
    ```
  - Mounted Routers: `api_v1_router` at `/api/v1` (wrapping `health`, `incidents`, `reports`) and `ws_router` at root (`/ws/v1/events`), plus `/docs`, `/redoc`, `/api/v1/openapi.json`.

### 3.2 Complete Inventory of Implemented Endpoints (Verified in `src/resilinet_soc/api/v1/`)

| Method & Path | Handler (`file`) | Auth / AuthZ | Response Schema (`domain/api.py`) | Purpose |
| --- | --- | --- | --- | --- |
| `GET /api/v1/health` | `liveness_check` (`health.py`) | None | `ApiResponse[HealthStatusResponse]` | Process liveness & `containment_mode` (`simulation` by default) |
| `GET /api/v1/health/ready` | `readiness_check` (`health.py`) | None | `ApiResponse[ReadinessResponse]` | Live SQLite/Postgres `SELECT 1`, Redis/memory cache, and enabled Kafka/Ollama/ChromaDB/Neo4j probes; `503` if required dependency unhealthy |
| `GET /api/v1/incidents` | `list_incidents` (`incidents.py`) | `get_current_principal` + `caller_scope` + `authorized_incident_ids` | `PaginatedResponse[IncidentSummaryResponse]` | Paginated (`page>=1`, `page_size<=200`), filterable (`severity`, `status`, `from`, `to`), sortable (`first_seen_at`, `last_seen_at`, `created_at`, `updated_at`, `severity`; `asc\|desc`) |
| `GET /api/v1/incidents/{incident_id}` | `get_incident_detail` (`incidents.py`) | `get_current_principal` + `authorize_incident_access` | `ApiResponse[IncidentDetailResponse]` | Metadata, `affected_asset_ids`, `event_ids`, `evidence_refs_by_role` (`observed_fact`, `inferred_correlation`, `contextual_knowledge`), `workflow_history` |
| `GET /api/v1/incidents/{incident_id}/reports` | `list_incident_reports` (`incidents.py`) | `get_current_principal` + `authorize_incident_access` | `ApiResponse[IncidentReportListResponse]` | Optional `?language=en\|ml`, `available_languages`, `latest_versions_by_language`, `reports: ReportSummaryResponse[]` |
| `GET /api/v1/incidents/{incident_id}/approvals` | `list_incident_approvals` (`incidents.py`) | `get_current_principal` + `authorize_incident_access` | `ApiResponse[IncidentApprovalListResponse]` | **Read-only** containment requests joined with `ContainmentApprovalDecisionORM` (`action_type`, `risk_score`, `risk_tier`, `status`, `approval_state`, `approver_id`, `expires_at`, etc.) |
| `GET /api/v1/reports/{report_id}` | `get_report_detail` (`reports.py`) | `get_current_principal` + parent incident `authorize_incident_access` | `ApiResponse[IncidentReportDetailResponse]` | Full versioned EN or ML report (`executive_summary`, `technical_report`, `full_narrative`, `timeline`, `recommendations`, `claims`, `evidence_refs`, `citation_tags`, `preserved_identifiers`) + atomic `REPORT_ACCESSED` audit commit |
| `GET /api/v1/reports/{report_id}/evidence` | `get_report_evidence` (`reports.py`) | `get_current_principal` + parent incident `authorize_incident_access` | `ApiResponse[ReportEvidenceListResponse]` | Sanitized `RedactedEvidenceMetadataResponse[]` (`secrets`/`raw_payload` scrubbed) + atomic `REPORT_ACCESSED` audit commit |
| `WS /ws/v1/events` | `stream_soc_events` (`ws.py`) | **None (Unprotected)** | Stream of `WebSocketEventEnvelope[dict]` | Channel filter `?channels=...` & history replay `?replay_limit=10` (`0..100`) |

### 3.3 Documented vs. Implemented Verification (`docs/api-contracts.md`)
All routes in `docs/api-contracts.md` Section 5 are **NOT IMPLEMENTED** in `src/resilinet_soc/api/`:
- `GET /api/v1/overview/metrics`
- `GET /api/v1/alerts`, `POST /api/v1/alerts/ingest`
- `POST /api/v1/incidents/{id}/investigate`
- `GET /api/v1/agents/runs`, `GET /api/v1/agents/config`
- `GET /api/v1/topology/graph`, `GET /api/v1/topology/paths`
- `POST /api/v1/containment/{id}/approve`, `POST /api/v1/containment/{id}/reject`, `POST /api/v1/containment/{id}/rollback`, `GET /api/v1/containment/{id}/verification`
- `GET /api/v1/audit-logs`
- `GET /api/v1/settings/runtime`

### 3.4 Relational Data Model & Internal Services (Not Yet HTTP-Exposed)
From `src/resilinet_soc/infrastructure/database/models.py`:
- **Ingestion / Alerts Storage:** `EventSourceORM`, `RawEventPayloadORM` (immutable raw JSON/text), `SecurityEventORM` (normalized OCSF finding), `IngestionRecordORM`, `ProcessingErrorORM`. Persisted via `IngestionService` / `SqlAlchemySecurityEventRepository`, **not exposed over REST**.
- **Evidence Map:** `EvidenceItemORM` (`evidence_role`: `observed_fact | inferred_correlation | contextual_knowledge`), `EvidenceClaimORM`, `EvidenceClaimLinkORM`. Linked to incidents via `IncidentEvidenceRefORM` and to reports via `IncidentReportORM.evidence_refs_json`. Sanitized metadata exposed via `GET /api/v1/reports/{report_id}/evidence` and summary refs via `GET /api/v1/incidents/{incident_id}`.
- **Containment & Verification:** `ContainmentPolicyDecisionORM`, `ContainmentActionRequestORM`, `ContainmentApprovalDecisionORM`, `ContainmentExecutionORM`, `ResponseVerificationORM`. Only read-only request+approval status is exposed at `GET /api/v1/incidents/{incident_id}/approvals`; execution records, rollbacks, verification checks, and POST approve/reject routes are **not** HTTP-exposed.
- **Audit Chain:** `AuditChainHeadORM` + `AuditRecordORM` (linear `sequence_no`, SHA-256 `previous_record_hash`/`record_hash`, `access_scope` in `{"restricted_audit", "soc_analyst", "admin"}`). Repository enforces insert+read-only; **no** REST endpoint exists to query `audit_records`.
- **Network Graph:** Abstracted via `InMemoryNetworkGraphRepository` & `Neo4jNetworkGraphRepository` (`graph/`); **no** REST endpoint exposes graph nodes/edges or BFS/DFS results directly.

---

## 4. Endpoint-to-Page Mapping

| Frontend Component / Page | Required Data | Verified Backend Endpoint | Response Schema | Integration Status | Gap |
| --- | --- | --- | --- | --- | --- |
| **TopNavbar / Sidebar Health** | System liveness (`healthy`, `containment_mode`) & infra readiness (`database`, `cache`, `ollama`, `kafka`, `chromadb`, `neo4j`) | `GET /api/v1/health`, `GET /api/v1/health/ready` | `ApiResponse[HealthStatusResponse]`, `ApiResponse[ReadinessResponse]` | **IMPLEMENTED** | TopNavbar currently hardcodes `"OPERATIONAL"` & `"5/5 Active"`. Readiness exposes DB/Kafka/Ollama/Chroma/Neo4j/Cache health, **not** individual LangGraph agent throughput. |
| **TopNavbar Global Search** | Cross-entity matches (alerts, incidents, agents, nodes) | `GET /api/v1/incidents` (incidents only) | `PaginatedResponse[IncidentSummaryResponse]` | **PARTIAL** | No `?q=` search param on `/api/v1/incidents`; no alert, agent, or topology endpoints exist to search across all 4 categories. |
| **TopNavbar Notifications** | Real-time triage, investigation, report, & approval notifications | `WS /ws/v1/events` | `WebSocketEventEnvelope[dict]` | **PARTIAL** | `event.ingested`, `incident.created/updated`, `report.generated/validation_failed` exist; `approval.requested/decided`, `containment.executed` are **not emitted**. WS lacks auth. |
| **TopNavbar Profile & Session** | Authenticated analyst identity (`principal_id`, `access_scope`) & login/logout | None | `AuthenticatedPrincipal` (internal DI only) | **NOT IMPLEMENTED** | Backend has no configured `AuthProviderProtocol`, no login/session/token endpoint, and no `/me` identity endpoint. |
| **Overview (`OverviewPage`)** | 4 KPI cards (`Total Events`, `Active Threats`, `Critical Incidents`, `Resolved`), `1H/6H/24H/7D` time-series, severity donut | None (`GET /api/v1/incidents` partial incident counts only) | `PaginatedResponse[IncidentSummaryResponse]` (only partial) | **PARTIAL** (Incidents card) / **NOT IMPLEMENTED** (KPIs & charts) | `ActiveIncidentsPanel` can use `GET /api/v1/incidents`. KPIs, MTTR, time-series buckets (`1H/6H/24H/7D`), and severity distribution across OCSF alerts lack endpoints (`/overview/metrics` is draft only). |
| **Alerts (`AlertsPage` / `AlertsDataTable`)** | Paginated/filterable OCSF alerts (`source_ip`, `dest_ip`, `dest_port`, `protocol`, `severity`, `alert_type`, triage status) | None | (`SecurityEventORM` in DB only) | **NOT IMPLEMENTED** | `/api/v1/alerts` & `/api/v1/alerts/ingest` are draft only. Backend stores `SecurityEventORM` + `IngestionRecordORM`, which has ingestion status (`normalized`, `duplicate`, etc.) rather than UI `AlertStatus`. |
| **Incidents (`IncidentsPage` / `IncidentCard`)** | List of incidents, severity/status filters, pagination, title, severity, status, `updated_at`, `event_count`, `evidence_count`, `report_count` | `GET /api/v1/incidents` | `PaginatedResponse[IncidentSummaryResponse]` | **PARTIAL** | Endpoint implemented & paginated; however lacks auth provider, lacks flat `assetIp`/`assignedAgent`/`mitreTactic` fields (available via detail/evidence), and backend statuses (`open/investigating/contained/resolved/closed`) + `info` severity mismatch UI types. |
| **Investigation (`InvestigationPage`)** | Selected incident header, affected assets, workflow history, Evidence Map grouped by `observed_fact` / `inferred_correlation` / `contextual_knowledge`, bilingual reports & claims, approval requests, manual re-investigate | `GET /api/v1/incidents/{id}`, `GET /api/v1/incidents/{id}/reports`, `GET /api/v1/incidents/{id}/approvals`, `GET /api/v1/reports/{report_id}`, `GET /api/v1/reports/{report_id}/evidence` | `IncidentDetailResponse`, `IncidentReportListResponse`, `IncidentApprovalListResponse`, `IncidentReportDetailResponse`, `ReportEvidenceListResponse` | **PARTIAL** | All 5 read endpoints are **IMPLEMENTED** (blocked on auth provider). **Gaps:** URL routing `/incidents/:incidentId` or query param missing; detail omits MITRE/Sigma/CVE/BlastRadius structured breakdown unless parsed from report/evidence content; manual `POST /investigate` and `POST approve/reject` do **not** exist. |
| **Agents (`AgentsPage` / `AgentStatusList`)** | Live 5-agent mesh operational status, active task, throughput/min, avg latency, confidence, heartbeat, model config | `WS /ws/v1/events` (`agent_execution` channel) | `WebSocketEventEnvelope[dict]` (`agent.stage_started`, `agent.stage_completed`) | **PARTIAL** (WS stage events only) / **NOT IMPLEMENTED** (REST metrics & config) | No `GET /api/v1/agents/runs` or `/agents/config`. Backend has no persistent agent heartbeat, throughput/min, or avg latency aggregator; `WorkflowExecutionService` suppresses `agent.stage_started` and intermediate stage completions in M6A. |
| **Network Topology (`NetworkTopologyPage` / `NetworkSummaryCard`)** | Monitored asset totals/breakdown, flagged nodes (`isolated`/`at_risk`/`healthy`), Neo4j graph nodes/edges, BFS reachability & DFS attack paths | `GET /api/v1/incidents/{id}` (`affected_asset_ids` + `neo4j_graph` evidence refs only) | `IncidentDetailResponse` (tiny partial subset) | **NOT IMPLEMENTED** | `GET /api/v1/topology/graph` & `/topology/paths` are draft only; internal `GraphRepository` is not HTTP-exposed. Backend tracks graph nodes/edges without a direct `"monitoredAssets: 1284"` inventory endpoint. |
| **Reports & Audit (`ReportsAuditPage`)** | (a) Audit logs ledger (`AUD-*`); (b) Bilingual EN/ML reports, claim validation, parity status, evidence metadata | `GET /api/v1/incidents/{id}/reports`, `GET /api/v1/reports/{id}`, `GET /api/v1/reports/{id}/evidence` (**Reports**) / None (**Audit logs**) | `IncidentReportListResponse`, `IncidentReportDetailResponse`, `ReportEvidenceListResponse` | **IMPLEMENTED** (Reports & Report Evidence once an `incident_id` / `report_id` is selected) / **NOT IMPLEMENTED** (`AuditRecordORM` feed) | Page currently renders **only** `MOCK_AUDIT_LOGS` (`GET /api/v1/audit-logs` is not implemented). Meanwhile, the implemented bilingual report & sanitized evidence endpoints have zero frontend UI yet. Note: backend enforces `audit_records` `access_scope` (admins/auditors vs `soc_analyst`). |
| **Settings (`SettingsPage`)** | Active provider mode (`mock` vs `live`), runtime safety mode (`containment_mode`), UTC/theme UI preferences | `GET /api/v1/health` (`containment_mode`, `environment`, `version`) | `ApiResponse[HealthStatusResponse]` | **PARTIAL** (safety mode & health) / **NOT APPLICABLE** (local UI theme/timezone preferences) | `GET /api/v1/settings/runtime` (weights `0.30/0.25/0.25/0.20`, thresholds `30/60/80`, `max_bfs_depth`, `max_hallucination_rate`, non-secret LLM model names) is not implemented. Local theme/display/provider selection needs no backend persistence. |

---

## 5. Type Compatibility Analysis

### 5.1 Field-by-Field Comparison & Mismatches

| Dimension | Frontend (`src/types/security.ts` & `src/lib/severity.ts`) | Backend (`domain/api.py`, `domain/enums.py`, `incidents/repository.py`) | Incompatibility & Impact | Proposed Adapter Strategy |
| --- | --- | --- | --- | --- |
| **Severity Values** | `"critical" \| "high" \| "medium" \| "low"` | `SeverityLevel`: `"critical" \| "high" \| "medium" \| "low" \| "info"` | `"info"` is undefined in `SEVERITY_META` and `SEVERITY_ORDER`; passing an `"info"` incident crashes `SeverityBadge`. | Extend `ThreatSeverity` to include `"info"` + unknown fallback style (`SeverityLevel \| (string & {})`). Map unknown backend strings to an explicit neutral badge displaying the raw value; **never drop or silently coerce `"info"` to `"low"`**. |
| **Incident Statuses** | `"containment_active" \| "investigating" \| "escalated" \| "mitigated"` | `Incident.status`: `"open" \| "investigating" \| "contained" \| "resolved" \| "closed"`; plus `latest_workflow_status: str \| null` (`"running"`, `"completed"`, `"completed_benign"`, `"failed"`) | 3 frontend statuses do not exist in backend; 4 backend statuses crash `INCIDENT_STATUS_META[status]`. | Replace/expand UI status map to support all 5 canonical backend statuses cleanly plus a safe fallback renderer for unmapped strings, displaying `latest_workflow_status` separately rather than conflating incident lifecycle with LangGraph workflow run state. |
| **Alert / Event Statuses** | `AlertStatus`: `"open" \| "triaging" \| "contained" \| "resolved"` | `SecurityEventORM` has **no `status` field**; `IngestionRecordORM.status`: `"normalized" \| "duplicate" \| "failed" \| "dead_lettered"` | Conceptual mismatch: UI assumes per-alert triage workflow status; backend separates immutable ingested OCSF finding from ingestion disposition. | Do not overload `IngestionRecordORM.status` as `AlertStatus` once `/alerts` is implemented; represent `ingestionStatus` cleanly if exposed, or await backend triage linkage. |
| **Timestamps & Timezones** | `timestamp`/`updatedAt`: ISO strings formatted by `formatSocTime`; `lastHeartbeat`: `"2s ago"`; `lastSyncedAt`: `"14:49:10 UTC"`; `timeLabel`: `"14:00"` | All API timestamps are ISO-8601 UTC `datetime` strings (`normalize_utc_timestamp`) | Mixed raw strings vs relative display strings (`"2s ago"` cannot be sorted/compared accurately). | Require backend adapters to parse and store raw ISO-8601 UTC timestamps and compute relative labels only in presentational helpers. |
| **Confidence & Risk Score** | `confidence` (`0–100`, e.g. `97`); `confidenceScore` (`96.4`, rendered `% conf`) | Evidence/Triage confidence & reliability: `0.0–1.0`; `risk_score`: `0.0–100.0`; `cvss_score`: `0.0–10.0` | **100× scale mismatch** on confidence + risk vs probability semantic confusion. | Keep numeric domain types explicitly unit-tagged (`confidenceRatio: number` `[0..1]` vs `blastRadiusScore: number` `[0..100]`); format ratios `(r * 100).toFixed(0)%` only at render time, displaying `resilinet-baseline-v1.0` & heuristic disclaimers where applicable. |
| **Evidence Provenance & Epistemic Roles** | Not modeled anywhere | `GroupedEvidenceRefs` (`observed_fact`, `inferred_correlation`, `contextual_knowledge`), `EvidenceSourceType` (13 values), `DataOrigin` (`simulated \| cic_ids2017 \| live_telemetry`), `RedactedEvidenceMetadataResponse` | Frontend cannot distinguish observed facts from inferred correlations or contextual TI (MITRE/Sigma/port-CVE/RAG), risking Constraint 10 violation. | Introduce dedicated TypeScript interfaces matching `GroupedEvidenceRefs` and `RedactedEvidenceMetadataResponse`, preserve raw unknown `epistemic_role`/`source_type` values verbatim, and render separate badges/sections (`Observed Fact`, `Inferred Correlation`, `Contextual Intelligence — Non-Proof`). |
| **Report Language & Validation** | Not modeled (`AuditLogEntry` only) | `ReportLanguage` (`"en" \| "ml"`), `ReportAudience` (`"executive" \| "technical"`), `validation_status`, `validation_metrics`, `parity_verified`, `source_english_report_id`, `regeneration_attempts` | Zero UI support for bilingual EN/ML reports, Malayalam Unicode typography, claim support statuses, or citation parity checks. | Add dedicated `IncidentReportSummary`, `IncidentReportDetail`, and `ReportClaim` TS types aligned verbatim to `domain/api.py`; handle non-standard `validation_status` strings gracefully without masking failed validation. |
| **Approval States** | Not modeled | `approval_state`: `"pending" \| "approved" \| "rejected" \| "expired"`; `status`: `"proposed" \| "pending_approval" \| "approved" \| "rejected" \| "executing" \| "executed" \| "failed" \| "rolled_back"`; `RiskTier`: `"low" \| "medium" \| "high" \| "critical"`; `requires_human_approval: boolean` | Frontend must distinguish **human approval state** from **containment execution status** and show TTL (`expires_at`), `risk_tier`, and nullable `approver_id`/`decision_rationale`. | Create typed `IncidentApprovalSummary` model preserving all backend enums + fallback rendering for unknown values; render `simulation` mode banner cleanly. |
| **Pagination & Filtering** | Client-side TanStack array slicing (`pageSize=6\|10`) | `PaginatedResponse[T]`: `{ data: T[], pagination: { page, page_size, total_items, total_pages }, meta }` | Calling `/api/v1/incidents` without server-side pagination breaks when total incidents exceed page size; backend does not support free-text search `?q=`. | Pass `page`, `page_size`, `severity`, `status`, `from`, `to`, `sort_by`, `sort_order` to API and configure TanStack Table `manualPagination: true`, `manualSorting: true`, `pageCount: pagination.total_pages`. Note `total_pages === 0` when empty. |
| **Optional & Nullable Fields + Envelopes** | Non-nullable mock fields (`assetIp`, `assignedAgent`, `mitreTactic`, `correlatedAlerts`, `incidents[0]`) | `latest_workflow_run_id \| null`, `source_english_report_id \| null`, `approver_id \| null`, `expires_at \| null`, `decided_at \| null`, `event_id \| null`, `ComponentHealth.latency_ms \| null`, wrapped inside `{ success, data, meta }` / `{ success, error, meta }` | Accessing `incidents[0]` without null guards crashes; flat card fields (`assetIp`, `assignedAgent`, `mitreTactic`) do not exist on `IncidentSummaryResponse`. | Unwrap `ApiResponse<T>` / `ErrorResponse` centrally; adapt `IncidentSummaryResponse` cleanly without inventing fake IPs/agents/tactics (use `event_count`, `evidence_count`, `report_count`, `affected_asset_ids`, or `"Unassigned / See Detail"`). |

### 5.2 Enum Unknown-Value Preservation Rule
Every frontend mapper must use open union + safe fallback helper logic:
```ts
export function mapStatusBadge(rawStatus: string, knownMeta: Record<string, BadgeMeta>): BadgeMeta & { raw: string } {
  const match = Object.hasOwn(knownMeta, rawStatus) ? knownMeta[rawStatus] : undefined;
  return match
    ? { ...match, raw: rawStatus }
    : { label: rawStatus, badgeClass: FALLBACK_BADGE_CLASS, dotClass: "bg-zinc-400", raw: rawStatus };
}
```
Unknown backend enum values are displayed verbatim rather than dropped or coerced.

---

## 6. Authentication & Security Assessment

### 6.1 Current Backend Authentication State (`src/resilinet_soc/api/dependencies.py`)
1. **Verified Fail-Closed Behavior:** All 6 endpoints on `/incidents` and `/reports` require `Depends(get_current_principal)` (`dependencies.py:81-97`).
   - Looks up `request.app.state.auth_provider` expecting `AuthProviderProtocol` (`authenticate(request) -> AuthenticatedPrincipal | None`).
   - Currently **`app.state.auth_provider` is NEVER set in `create_app()`** (`main.py`), nor does `.env.example` configure OIDC/JWT settings.
   - Therefore, live HTTP requests to `/api/v1/incidents*` and `/api/v1/reports*` always fail closed with `401 AUTHENTICATION_REQUIRED` (`details.reason = "no_verified_auth_provider"`).
   - Forged identity headers (`X-User-Id`, `X-Role`, `X-Scope`, `X-Access-Scope`, `X-Principal`) are explicitly tested (`test_incidents_reports_api.py:579-597`) and rejected with `401`.
2. **Scope Hierarchy & Per-Incident IDOR Checks (`dependencies.py:100-159`, `audit/repository.py:27-31`):**
   - `AccessScope`: `"soc_analyst"` (accesses `soc_analyst` only), `"restricted_audit"` (`soc_analyst` + `restricted_audit`), `"admin"` (all 3).
   - Optional `authorized_incident_ids: frozenset[str] | None` restricts caller access to explicit incident allowlists; violations commit an immutable `AUTHORIZATION_FAILED` audit record (`SCOPE_DENIED` or `IDOR_DENIED`) and return `403 AUTHORIZATION_FAILED`.
   - `GET /api/v1/incidents` pre-filters SQL queries by caller scope and `authorized_incident_ids` so restricted incidents never appear in lists.
3. **Critical Security Finding on WebSocket Route (`api/v1/ws.py`):**
   - `WS /ws/v1/events` **does NOT invoke `get_current_principal`** and **does NOT filter `WebSocketEventEnvelope` frames by `access_scope` or `authorized_incident_ids`**. If deployed behind an auth provider without fixing WS authentication/filtering first, any client opening `/ws/v1/events` could observe metadata (`incident_id`, `title`, `severity`, `report_id`) belonging to `restricted_audit` or unauthorized incidents.

### 6.2 Frontend Security Requirements (Once Server Auth Provider Exists)
- **Authentication Flow:** Backend must first implement a real server-side `AuthProviderProtocol` (e.g., signed HttpOnly session cookie or short-lived OIDC/JWT bearer + login/logout/refresh + `GET /api/v1/auth/me` returning `{ principal_id, access_scope, authorized_incident_ids? }`). Do **not** add insecure header-spoofing middleware or hardcode dev admin credentials in Vite bundles.
- **Token / Session Storage:** Prefer **HttpOnly + SameSite=Lax/Strict + Secure cookies** managed by the backend (immune to XSS `localStorage` exfiltration). If bearer JWTs are chosen instead, keep the access token in **memory only** (React context ref/state) backed by an HttpOnly refresh cookie; never store long-lived tokens or secrets in `localStorage`.
- **Authorization Headers & CORS:** `main.py` already configures `CORSMiddleware` with `allow_credentials=True` and `allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"]`. Frontend `fetch(..., { credentials: "include" })` works with cookies out of the box on Vite port `5173`; non-default frontend hosts/ports must be added to `APP_CORS_ORIGINS` (or proxied cleanly via Vite dev server on same origin).
- **401 & 403 Handling:**
  - Global `401 AUTHENTICATION_REQUIRED`: Clear cached session/principal state, pause WS reconnect loop, redirect to login view (preserving return URL) or prompt re-authentication on token/session expiration.
  - Page/Card `403 AUTHORIZATION_FAILED`: **Do NOT log the user out**; render explicit `"Access Restricted"` state showing `error.details.reason_code` (`SCOPE_DENIED` vs `IDOR_DENIED`) while preserving `meta.correlation_id` for audit traceability.

---

## 7. WebSocket Assessment

### 7.1 Verified Transport Contract (`src/resilinet_soc/api/v1/ws.py`, `src/resilinet_soc/events/bus.py`)
- **URL:** `ws://<host>:<port>/ws/v1/events?channels=<comma-separated>&replay_limit=<0..100>` (default `replay_limit=10`; `wss://` under TLS). Note `ws_router` has no `/api/v1` prefix.
- **Channels (`WebSocketChannel`):** `event_processing`, `agent_execution`, `incident_updates`, `containment_approvals`. Unknown channel strings in `?channels=` are silently ignored (`ws.py:19-21`).
- **Envelope (`WebSocketEventEnvelope[T]`):**
  ```json
  {
    "event_id": "wse-000001-a1b2c3d4",
    "event_type": "incident.created",
    "channel": "incident_updates",
    "incident_id": "inc-...",
    "correlation_id": "corr-...",
    "sequence_no": 1,
    "timestamp": "2026-12-08T14:47:22Z",
    "payload": {}
  }
  ```
- **Sanitization:** `sanitize_websocket_payload` redacts sensitive keys (`api_key`, `password`, `authorization`, etc.) and replaces `_STRIPPED_RAW_KEYS` (`raw_payload`, `raw_text`, `raw_event`, `headers`, `cookies`, etc.) with `"[STRIPPED]"`.

### 7.2 Actual Backend Emission vs. Enum Definitions (Crucial Reality Check)

| `WebSocketEventType` | Channel | Emitted in `WorkflowExecutionService` (`runner.py`)? | Emitted in Other Services? | Frontend Consumers |
| --- | --- | --- | --- | --- |
| `event.ingested` | `event_processing` | **Yes** (`runner.py:135`) | `ConditionalWorkflowOrchestrator` (`workflow.py:413`) | Overview event counter / live ingestion toast |
| `event.normalized` | `event_processing` | **No** | **No emitter anywhere in `src/`** | *(Not available)* |
| `agent.stage_started` | `agent_execution` | **No** (`ctx.event_bus=None` in Phase 1) | `ConditionalWorkflowOrchestrator` (`workflow.py:392`) | Agents live pulse (`AgentsPage`) |
| `agent.stage_completed` | `agent_execution` | **Yes (Partial)** — only benign `detection_triage` (`235`) & final `reporting` (`338`) | `ConditionalWorkflowOrchestrator` (all 5 agent stages) | Agents live pulse + Investigation timeline |
| `agent.routed` | `agent_execution` | **No** | **No emitter anywhere in `src/`** | *(Not available)* |
| `incident.created` | `incident_updates` | **Yes** (post-Phase 1 & Phase 3 via `IncidentPersistenceService`) | `IncidentPersistenceService` (`incidents/service.py:151`) | Incidents list, Overview panel, Bell notifications |
| `incident.updated` | `incident_updates` | **Yes** (post-Phase 3 completion via `IncidentPersistenceService`) | `IncidentPersistenceService` (`incidents/service.py:151`) | Incidents list, Detail view invalidation |
| `investigation.updated` | `incident_updates` | **No** (`runner.py` sets `ctx.event_bus=None` in Phase 1) | `InvestigationAgent` (`investigation.py:246` only when `ctx.event_bus != None`) | Topology / Investigation |
| `risk.assessed` | `incident_updates` | **No** (`runner.py` sets `ctx.event_bus=None` in Phase 1) | `run_risk_assessment_node` (`workflow.py:269`) | Investigation / Containment risk badge |
| `report.generated` | `incident_updates` | **Yes** (Phase 2 EN & ML via `EvidenceBackedReportingService`) | `EvidenceBackedReportingService` (`reporting/service.py:215`) | Incident Reports list / Notifications |
| `report.validation_failed` | `incident_updates` | **Yes** (Phase 2 hallucination/parity rejection) | `EvidenceBackedReportingService` (`reporting/service.py:189`) | Notifications / Investigation status warning |
| `approval.requested` | `containment_approvals` | **No** | **No emitter anywhere in `src/`** | *(Not available until wired in HITL service/endpoints)* |
| `approval.decided` | `containment_approvals` | **No** | **No emitter anywhere in `src/`** | *(Not available)* |
| `containment.executed` | `containment_approvals` | **No** | **No emitter anywhere in `src/`** | *(Not available)* |
| `verification.completed` | `incident_updates` | **No** | **No emitter anywhere in `src/`** | *(Not available)* |

### 7.3 Process, Protocol & Reconnection Gaps
1. **Single-Process In-Memory Limitation:** `app.state.event_bus = InMemoryEventBus()` runs strictly inside one Python event loop (`history_size=500`, monotonic `sequence_no` resets to `1` on server restart). A Redis/multi-worker adapter does not exist yet despite `CACHE_BACKEND=redis` config (`core/config.py`). Furthermore, **no HTTP endpoint or FastAPI lifespan task currently runs `WorkflowExecutionService` or `KafkaIngestionWorker` attached to `app.state.event_bus`**, so opening `/ws/v1/events` on a standalone `uvicorn` API process receives `0` frames until ingestion/workflow triggers are wired into FastAPI!
2. **Documentation vs. Code Drift on Reconnect/Heartbeat:** `docs/api-contracts.md` mentions `last_sequence_no` catch-up and server ping frames, **neither of which exists in `api/v1/ws.py`** (only `replay_limit` `0..100` exists; passing `last_sequence_no` is ignored).
3. **Required Frontend Reconnect Strategy:** Implement exponential backoff with jitter (`1s -> 2s -> 4s ... max 30s`), deduplicate frames by `(event_id)` / monotonic `sequence_no` guard (resetting high-water mark if `sequence_no` drops after server restart), and perform REST refetch (`GET /api/v1/incidents` etc.) whenever WebSocket reconnects or sequence gaps occur. Close cleanly (`401`/`403`/unauth) without infinite tight retry loops on auth failure.

---

## 8. Mock-Data Migration Strategy

Every mock export in `src/mock-data/` must remain isolated behind a `DataProvider` interface (`mode: "mock" | "live"`, selected explicitly via `VITE_DATA_PROVIDER` defaulting safely until live contracts are ready). Mock data and live API data must **never** be merged in the same table or panel, and the UI must visibly indicate `"DEMO / MOCK TELEMETRY"` whenever mock mode is active.

| Mock Export & Location | Consumers | Real Backend Source Exists? | Proposed Migration / Replacement | Retain in Demo/Dev Mode? |
| --- | --- | --- | --- | --- |
| `MOCK_INCIDENTS` (`src/mock-data/incidents.ts`) | `useSocData`, `useGlobalSearch`, `OverviewPage`, `IncidentsPage`, `InvestigationPage` | **Yes** (`GET /api/v1/incidents`, `GET /api/v1/incidents/{id}`) | Migrate in **M7C** once server auth + CORS verified; adapt `IncidentSummaryResponse` + remove fake `assignedAgent`/`assetIp` assumptions | Yes, strictly isolated behind `mock` provider |
| `MOCK_NOTIFICATIONS` (`src/mock-data/network.ts`) | `useSocData`, `TopNavbar` | **Partial** (`WS /ws/v1/events` for ingested/incident/report; no approval WS yet) | Derive live notification feed from validated `WebSocketEventEnvelope` frames + local read-tracking (`in-memory`/`IndexedDB` or server preference later); never fake approval alerts | Yes (explicit demo mode) |
| `MOCK_SECURITY_ALERTS` (`src/mock-data/alerts.ts`) | `useSocData`, `useGlobalSearch`, `OverviewPage`, `AlertsPage`, `AlertsDataTable` | **No** (`SecurityEventORM` exists in DB, zero REST endpoints) | Requires new backend `GET /api/v1/alerts` endpoint (M7B backend prereq) before replacing in UI (`AlertsPage`, `OverviewPage` table) | Yes until `GET /api/v1/alerts` ships; show explicit unavailable state in `live` mode before then |
| `MOCK_KPI_METRICS`, `MOCK_SECURITY_EVENTS_BY_RANGE`, `MOCK_SEVERITY_DISTRIBUTION` (`src/mock-data/metrics.ts`) | `useSocData`, `OverviewPage`, `MetricCard`, `SecurityEventsChart`, `ThreatSeverityChart` | **No** (`/api/v1/overview/metrics` is draft only) | Requires new backend aggregation endpoint (M7B prereq) querying `security_events`, `incidents`, and `evidence_claims`; never extrapolate fake trends or MTTR in live mode | Yes (demo mode only); `live` mode shows `"Telemetry Aggregation API Pending"` / `0` real data notice |
| `MOCK_AI_AGENTS` (`src/mock-data/agents.ts`) | `useSocData`, `useGlobalSearch`, `OverviewPage`, `AgentsPage`, `AgentStatusList` | **Partial/Minimal** (static `AgentRole` 5 roles + WS `agent.stage_*`; zero throughput/latency/confidence aggregation API) | Requires backend `GET /api/v1/agents/runs` & `/agents/config` + attaching `WorkflowExecutionService` telemetry or emitting real per-stage WS timings from M6A runner | Yes (demo mode only); do **not** show fake `6,420 ev/min` throughput in `live` mode |
| `MOCK_NETWORK_SUMMARY` (`src/mock-data/network.ts`) | `useSocData`, `useGlobalSearch`, `OverviewPage`, `NetworkTopologyPage`, `NetworkSummaryCard` | **No** (internal `GraphRepository` exists; zero REST endpoints) | Requires backend `GET /api/v1/topology/graph` & `/topology/paths` (M7B prereq); display real `IncidentDetailResponse.affected_asset_ids` on incident pages meanwhile | Yes (demo mode only) |
| `MOCK_AUDIT_LOGS` (`src/mock-data/network.ts`) | `useSocData`, `ReportsAuditPage` | **No** (`AuditRecordORM` + `SqlAlchemyAuditRepository` exist; zero REST endpoints) | Requires backend `GET /api/v1/audit-logs` scoped to `principal.access_scope`; meanwhile wire `ReportsAuditPage` to real `/api/v1/incidents/{id}/reports`, `/api/v1/reports/{id}`, and `/evidence` | Yes (demo mode only) |
| `SIDEBAR_NAVIGATION` (`src/mock-data/navigation.ts`) | `Sidebar` | **Structural (UI config)** + dynamic counts (`badge: 27`, `4`) | Keep static route config in `src/config/navigation.ts`; compute badges dynamically from live counts (`null` / hidden when unloaded or `live` endpoint absent rather than `27` / `4`) | Remove static numbers immediately on M7 live integration |

---

## 9. Missing Backend Capabilities vs. Implemented Internals

To avoid inventing nonexistent endpoints while preparing M7B, backend gaps fall into **four clean categories**:

1. **Authentication & Security Prerequisites (Critical Path):**
   - Concrete `AuthProviderProtocol` implementation wired to `app.state.auth_provider` (login/logout/session or OIDC/JWT verification + `GET /api/v1/auth/me`).
   - WebSocket handshake authentication and `access_scope` / `authorized_incident_ids` filtering in `api/v1/ws.py` + `InMemoryEventBus` metadata filtering.
2. **REST Endpoints Whose Persistence/Services ALREADY Exist (Low Backend Lift):**
   - `GET /api/v1/alerts` (+ optional `/alerts/{event_id}`): Query `SecurityEventORM` + `IngestionRecordORM` (requires caller scope/redaction rules so unredacted `RawEventPayloadORM` secrets stay server-side).
   - `GET /api/v1/audit-logs`: Wrap existing `SqlAlchemyAuditRepository.list_records(caller_scope=...)` + optional `incident_id` filter & chain verification badge (`AuditService.verify_integrity()`).
   - `GET /api/v1/incidents/{incident_id}/containment` or `/verification`: Expose already persisted `ContainmentPolicyDecisionORM`, `ContainmentExecutionORM`, and `ResponseVerificationORM` read-only.
   - `POST /api/v1/containment/{action_id}/approve` & `/reject`: Wrap existing `ContainmentWorkflowService.decide_approval(...)` (binding `approver_id` strictly from verified `AuthenticatedPrincipal.principal_id`, enforcing deterministic HITL policy, executing simulation if configured, optionally emitting new WS events).
   - `GET /api/v1/topology/graph` & `/topology/paths`: Expose `NetworkGraphService` (`get_dependency_reachability`, `discover_attack_paths`) cleanly over read-only REST.
   - `GET /api/v1/settings/runtime`: Serialize sanitized non-secret subset of `Settings` (`safety`, `risk`, `agent`, `neo4j` bounds, model names, feature flags — explicitly excluding passwords/Redis URLs).
3. **New Backend Aggregations / Endpoints Not Yet Implemented (Medium Lift):**
   - `GET /api/v1/overview/metrics`: Aggregate SQL time-buckets (`1H`, `6H`, `24H`, `7D`), severity counts including `"info"`, incident status counts, and pending approval counts.
   - `GET /api/v1/agents/runs` & `POST /api/v1/alerts/ingest` / `POST /api/v1/incidents/{id}/investigate`: Persisted workflow execution run logs (duration, route history, stage status — currently workflow timings exist only in M6B offline evaluation benchmarks, not in production DB!) and async HTTP workflow trigger publishing into `app.state.event_bus`.
4. **Missing WebSocket Emitters & Transport Resilience:**
   - Emit `approval.requested`, `approval.decided`, `containment.executed`, `verification.completed` from containment/verification workflows into `EventBusProtocol`.
   - Enable post-commit intermediate stage status events in `WorkflowExecutionService` (if live per-agent progress is desired), add WS heartbeat ping frames, and add `last_sequence_no` reconnect support if catching up across drops.

---

## 10. Proposed Frontend Integration Architecture

Design principle: preserve every existing visual design token, layout, chart, and reusable component in `Project--main`; add **zero external dependencies unless strictly justified** (native `fetch` + typed runtime adapters + lightweight React Context/`useReducer` cleanly cover initial live integration without `@tanstack/react-query` or `axios`; TanStack Query can be reconsidered only if multi-page background polling/invalidation complexity grows beyond M7D).

```text
src/
├── config/
│   ├── env.ts                  # Reads VITE_API_BASE_URL, VITE_WS_BASE_URL, VITE_DATA_PROVIDER ("mock" | "live")
│   └── navigation.ts           # Route config detached from hardcoded mock badges (27 / 4 removed)
├── services/
│   ├── httpClient.ts           # fetch wrapper, X-Correlation-ID header propagation, credentials:"include", ApiResponse/ErrorResponse unwrapping
│   ├── authService.ts          # login / logout / getCurrentUser (/api/v1/auth/* once implemented)
│   ├── socApiService.ts        # Typed endpoints: health, readiness, incidents, detail, reports, evidence, approvals (+ M7B endpoints)
│   └── wsClient.ts             # Reconnecting WebSocket client (exponential backoff + jitter, sequence_no tracking, channel filter)
├── adapters/
│   ├── errorAdapter.ts         # Normalizes ErrorResponse (401 vs 403 IDOR/SCOPE_DENIED vs 404 vs 503 vs network)
│   ├── statusSeverityAdapter.ts# Expands ThreatSeverity (+ "info") & IncidentStatus + preserves unknown enums verbatim
│   └── socAdapters.ts          # Maps backend DTOs -> clean UI view models without fabricating missing fields
├── providers/
│   ├── AuthProvider.tsx        # Principal session state, 401 handler, protected route wrapper
│   └── SocDataProvider.tsx     # Explicit "mock" vs "live" selector; live REST + WS state updates; per-section loading & error states
└── components/common/
    ├── DataModeBanner.tsx      # Unmistakably labels "MOCK TELEMETRY (DEV DEMO)" vs "LIVE API" + simulation safety notice
    └── ErrorBanner.tsx         # Actionable error surface with retry button and correlation_id display
```

### Core Architectural Rules
1. **Explicit Environment Config (`config/env.ts` + `vite.config.ts`):**
   - Configure `VITE_API_BASE_URL` (default `http://127.0.0.1:8000`) and `VITE_DATA_PROVIDER` (`"mock" | "live"`).
   - Add Vite dev `server.proxy` optional convenience for `/api` & `/ws` while ensuring `APP_CORS_ORIGINS` (`http://localhost:5173`, `http://127.0.0.1:5173`) handles cross-origin fetches with credentials cleanly.
2. **Centralized HTTP Client (`services/httpClient.ts`):**
   - Attaches `Accept: application/json`, optional `X-Correlation-ID`, and `credentials: "include"`.
   - Unwraps `{ success: true, data, pagination?, meta }` and converts non-2xx JSON `ErrorResponse` (or non-JSON network/502 errors) into a structured `SocApiError` carrying `statusCode`, `code`, `message`, `details`, and `correlationId`.
3. **Strict Mock vs. Live Isolation (`providers/SocDataProvider.tsx`):**
   - `mock` mode serves isolated `src/mock-data/` exclusively and renders a persistent badge/banner (`MOCK DEMO MODE — Simulated Frontend Fixtures`).
   - `live` mode **never falls back silently to mock fixtures** on 401/403/500/404/empty or unimplemented endpoints—it displays explicit page/widget loading skeletons, empty states (`EmptyState`), API errors (`ErrorBanner` with `correlation_id`), or `"Endpoint not yet implemented (M7B+)"` banners on unimplemented sections.
4. **Resilient Real-Time State Sync (`services/wsClient.ts`):**
   - Connects only in `live` mode when authenticated (once WS auth lands).
   - Subscribes to `incident_updates,agent_execution,event_processing` (plus `containment_approvals` when active).
   - Uses `WebSocketEventEnvelope` events to trigger lightweight notification additions and targeted cache/page refetches (e.g., `incident.created`/`incident.updated` triggers `listIncidents` / active `getIncidentDetail`; `report.generated` refreshes `listIncidentReports`).

---

## 11. Staged M7 Implementation Plan

Note separation: **Backend Prerequisites (`M7B-Backend`)** are strictly separated from **Frontend Integration Milestones (`M7B-Frontend`–`M7E`)** so existing M1–M6B invariants stay untouched unless explicitly scoped and approved.

| Milestone | Exact Scope | Likely Files to Change | Backend Dependencies | Acceptance Criteria | Required Tests | Risks & Open Questions |
| --- | --- | --- | --- | --- | --- | --- |
| **M7B-BE: Auth, WS Security & Read Endpoints** *(Backend scope — separate from frontend work)* | 1. Implement concrete `AuthProviderProtocol` (OIDC/JWT or signed HttpOnly cookie session + `POST /api/v1/auth/login`, `/logout`, `GET /api/v1/auth/me`).<br>2. Authenticate `WS /ws/v1/events` & filter envelopes by caller `access_scope` + `authorized_incident_ids`.<br>3. Implement missing read-only routes from `docs/api-contracts.md` Sec 5 (`/alerts`, `/overview/metrics`, `/audit-logs`, `/topology/graph`, `/topology/paths`, `/agents/config`, `/agents/runs`, `/settings/runtime`, `/containment/{id}/verification`).<br>4. Add human-authenticated `POST /api/v1/containment/{id}/approve` & `/reject` (+ WS events). | Backend: `api/v1/*`, `api/dependencies.py`, `main.py`, `events/bus.py`, `containment/`, `incidents/`, `tests/integration/`. | M1–M6B services & DB tables (`0001`–`0004`). | Fail-closed auth verified live; WS rejects unauth connections and enforces scope/IDOR; all new endpoints maintain audit hash chain and zero simulation bypass. | Integration tests for login/session expiry, 401/403 audit commits, WS auth + scope isolation, and new read/HITL REST contracts. | **Open Question:** Which auth mechanism should be implemented (`HttpOnly cookie session` vs `OIDC/JWT bearer`)? Do workflow runs need a persisted `workflow_runs` table for `/agents/runs`? |
| **M7B-FE: Frontend Foundation, Config, Health & Auth Shell** | 1. Fix hardcoded crash vectors (`InvestigationPage` empty check, `SEVERITY_META` `"info"` + unknown fallbacks, `StatusBadge` fallbacks, remove fake sidebar counts `27`/`4`).<br>2. Add `config/env.ts`, `httpClient.ts`, `errorAdapter.ts`, `AuthProvider.tsx`, `LoginView`, `DataModeBanner`, `ErrorBanner`.<br>3. Wire `TopNavbar` & `SettingsPage` to `/api/v1/health` & `/api/v1/health/ready` in `live` mode while preserving `mock` mode toggle cleanly. | Frontend: `src/config/*`, `src/services/*`, `src/adapters/*`, `src/providers/*`, `src/types/security.ts`, `src/lib/severity.ts`, `TopNavbar.tsx`, `Sidebar.tsx`, `SettingsPage.tsx`, `InvestigationPage.tsx`, `vite.config.ts`. | `GET /api/v1/health`, `GET /api/v1/health/ready` (already **IMPLEMENTED**); `M7B-BE` auth endpoints for session UI. | Zero crashes on `"info"` severity or unknown backend strings; explicit `MOCK DEMO` vs `LIVE API` indicator; 401 triggers login flow cleanly; live `/health/ready` reflects real dependency states. | Unit tests (Vitest + MSW/fetch mocks) for envelope unwrapping, enum fallbacks, `401`/`403` handling, empty state guards, and typecheck (`tsc --noEmit`). | Check if Vitest + React Testing Library should be added as devDependencies in M7B-FE (currently absent in `package.json`). |
| **M7C: Live Incidents, Bilingual EN/ML Reports, Evidence Map & Approvals (Read-Only)** | 1. Migrate `IncidentsPage` & `OverviewPage` `ActiveIncidentsPanel` to `GET /api/v1/incidents` with server pagination/sorting/filtering.<br>2. Add route `/incidents/:incidentId` (or `/investigation/:incidentId`) wired to `GET /api/v1/incidents/{id}`, `/approvals`, `/incidents/{id}/reports`, `GET /api/v1/reports/{id}`, and `GET /api/v1/reports/{id}/evidence`.<br>3. Build Evidence Map viewer strictly grouping `observed_fact`, `inferred_correlation`, and `contextual_knowledge`, plus EN/ML report switcher and claim/parity verification badges. | Frontend: `IncidentsPage.tsx`, `IncidentCard.tsx`, `InvestigationPage.tsx`, `ReportsAuditPage.tsx` (or new subcomponents), `socApiService.ts`, `socAdapters.ts`, `App.tsx`. | **Already IMPLEMENTED in M6A** (`/api/v1/incidents*`, `/api/v1/reports*`) gated behind `M7B-BE` auth provider. | Server-paginated incidents list matches backend scope; selecting an incident renders grouped Evidence Map (preserving provenance separation), EN & ML versioned reports, read-only HITL approval cards, and surfaces `403 AUTHORIZATION_FAILED` cleanly. | Component + mock-API integration tests covering pagination, EN/ML switching, epistemic bucket rendering, redacted metadata display, and `403 IDOR_DENIED` UI. | Decide how `GET /api/v1/incidents/{id}` exposes MITRE/Sigma/CVE details vs parsing `evidence_refs`/`report` (summary refs currently omit `content`/`metadata`). |
| **M7D: Live Alerts, Overview Telemetry, Audit Logs & Topology Integration** | 1. Migrate `AlertsDataTable` & `AlertsPage` to server-side paginated/filtered `GET /api/v1/alerts`.<br>2. Wire `OverviewPage` KPIs, `SecurityEventsChart`, `ThreatSeverityChart` to `/api/v1/overview/metrics`.<br>3. Wire `ReportsAuditPage` audit table to `/api/v1/audit-logs` with `access_scope` gating & chain integrity status.<br>4. Wire `NetworkTopologyPage` to `/api/v1/topology/graph` & `/topology/paths` (removing `"2 isolated · 2 at risk"` hardcoding). | Frontend: `OverviewPage.tsx`, `AlertsPage.tsx`, `AlertsDataTable.tsx`, `ReportsAuditPage.tsx`, `NetworkTopologyPage.tsx`, `NetworkSummaryCard.tsx`, `TopNavbar.tsx` (`useGlobalSearch`). | Requires `M7B-BE` new read endpoints (`/alerts`, `/overview/metrics`, `/audit-logs`, `/topology/*`). | Zero mock telemetry shown in `live` mode; all charts & tables display real PostgreSQL/SQLite/Neo4j counts or empty states cleanly. | Integration tests verifying empty-DB zero states, server pagination/filtering on alerts, `info` severity chart slice handling, and audit scope 403 behavior. | Does `OverviewPage` chart need `"info"` slice color (`slate`/`zinc`) added to `SEVERITY_META`? Yes. |
| **M7E: Real-Time WebSockets, Agent Live View & HITL Containment Actions** | 1. Connect authenticated `WS /ws/v1/events` stream driving live notifications, workflow stage indicators (`AgentsPage`), and selective REST invalidation.<br>2. Implement HITL Approve / Reject action modal bound to `action_id`, `target_asset_id`, `risk_assessment_id`, `policy_decision_id`, rationale input, TTL countdown (`expires_at`), and post-containment verification status (`VERIFIED`/`FAILED`/`INCONCLUSIVE`). | Frontend: `wsClient.ts`, `SocDataProvider.tsx`, `AgentsPage.tsx`, `TopNavbar.tsx`, new `ContainmentApprovalPanel.tsx`. | Requires `M7B-BE` WS auth/scope filtering, `approval.*`/`containment.*` WS emitters, `POST approve/reject`, and `GET /agents/runs`. | Real-time reconnection & sequence recovery verified; HITL approval actions strictly enforce binding + simulation disclosure; never allow disabling safety gates or arbitrary commands from UI. | E2E workflow tests verifying live WS updates, reconnect catch-up, double-submit prevention (`idempotency_key`), expired approval error UI, and strict simulation labeling. | FastAPI process must run or bridge `WorkflowExecutionService` / `KafkaIngestionWorker` into `app.state.event_bus` (or Redis pub/sub for multi-worker). |

---

## 12. Risks, Mitigations & Acceptance Criteria

### Key Technical Risks & Unresolved Questions
1. **Unauthenticated WebSocket Leak Risk:** Shipping WS streaming before adding principal authentication and `access_scope` filtering to `ws.py` violates incident confidentiality (`restricted_audit` / IDOR boundaries). **Mitigation:** Block live WS rollout until `M7B-BE` enforces handshake auth + per-envelope scope filtering.
2. **Audit Log Access Scope Friction:** In `dependencies.py` / `audit/repository.py`, `AccessScope = "soc_analyst"` can read only `"soc_analyst"` audit records, whereas workflow/policy/security denials default to `"restricted_audit"`. When `/api/v1/audit-logs` is built, role UX expectations between `"soc_analyst"`, `"restricted_audit"`, and `"admin"` must be explicitly decided.
3. **Process Separation (Kafka Worker vs. FastAPI API):** `KafkaIngestionWorker` and `WorkflowExecutionService` are currently standalone classes not instantiated inside `main.py` lifespan. Without either a shared multi-process event bus (e.g., Redis Pub/Sub) or running background tasks inside the FastAPI worker, `/ws/v1/events` stays silent in production deployments.
4. **Incident List Metadata Gaps (`IncidentSummaryResponse`):** Frontend `IncidentCard` prominently renders `assetIp`, `assignedAgent`, and `mitreTactic`, none of which exist as top-level columns on `IncidentSummaryResponse`. Design decision needed: adapt `IncidentCard` cleanly to available fields (`event_count`, `evidence_count`, `report_count`, `latest_workflow_status`) or enrich the summary serializer in `M7B-BE`.
5. **Frontend Test & Environment Tooling:** `Project--main` currently has **no** test suite or ESLint setup, so adding Vitest + React Testing Library during `M7B-FE` is strongly recommended to verify adapters and auth guards alongside backend `pytest`.

### Global M7A Exit / Review Checklist
- [x] Inspected full `Project--main` frontend archive read-only.
- [x] Inspected full `resilinet-soc` backend source, ORM schemas, REST/WS routes, and docs read-only.
- [x] Mapped all 8 pages with strict `IMPLEMENTED` / `PARTIAL` / `NOT IMPLEMENTED` / `NOT APPLICABLE` labels and zero invented endpoints.
- [x] Cataloged all 10 domain type/status/scale/epistemic compatibility gaps and mitigation strategies.
- [x] Audited fail-closed REST auth vs. unprotected WS gap.
- [x] Produced staged M7B–M7E roadmap ready for architectural review prior to code implementation.
