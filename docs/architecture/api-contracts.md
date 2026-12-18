# RESILINET-SOC — API & WebSocket Documentation (Milestone 1 & Draft Contracts)

## 1. Conventions & Envelopes

- **Base Path:** `/api/v1`
- **Content-Type:** `application/json`
- **Correlation Header:** Clients may send `X-Correlation-ID` (4–128 safe chars); the API returns `X-Correlation-ID` on every response and echoes it in `meta.correlation_id`.
- **Pagination Query Params (Draft for list endpoints):** `page` (`>= 1`, default `1`), `page_size` (`1..200`, default `20`), `sort_by`, `sort_order` (`asc|desc`).

### Standard Success Envelope (`ApiResponse[T]`)
```json
{
  "success": true,
  "data": {},
  "meta": {
    "timestamp": "2026-12-03T10:00:00Z",
    "correlation_id": "abc123...",
    "api_version": "v1"
  }
}
```

### Standard Error Envelope (`ErrorResponse`)
```json
{
  "success": false,
  "error": {
    "code": "REQUEST_VALIDATION_ERROR",
    "message": "Request validation failed.",
    "status_code": 422,
    "details": [
      {
        "location": ["query", "page"],
        "message": "Input should be greater than or equal to 1",
        "type": "greater_than_equal"
      }
    ]
  },
  "meta": {
    "timestamp": "2026-12-03T10:00:00Z",
    "correlation_id": "abc123..."
  }
}
```

---

## 2. Implemented Endpoints (Milestone 1)

### `GET /api/v1/health` (Application Liveness)
Verifies solely that the FastAPI application process is running and able to handle HTTP requests. **Does not depend on external infrastructure.**
- **Status Codes:** `200 OK`
- **Response (`data`):**
```json
{
  "service": "RESILINET-SOC",
  "version": "0.1.0",
  "environment": "development",
  "containment_mode": "simulation",
  "status": "healthy"
}
```

### `GET /api/v1/health/ready` (Infrastructure Dependency Readiness)
Explicitly separates application process availability (`application_available`, `application_status`) from actual infrastructure dependency availability (`dependencies_ready`, `required_dependencies_healthy`, and per-component probes for `database`, `cache`, `kafka`, `ollama`, `chromadb`, `neo4j`).
- **Status Codes:**
  - `200 OK`: Application is up and all required dependencies (`database`, `cache`) are healthy. Enabled optional dependencies report `"healthy"` or `"degraded"`; disabled optional services report `"disabled"`.
  - `503 Service Unavailable`: Application process is alive (`application_available: true`), but one or more required dependencies failed (`required_dependencies_healthy: false`).
- **Response (`data`):**
```json
{
  "service": "RESILINET-SOC",
  "version": "0.1.0",
  "application_available": true,
  "application_status": "healthy",
  "dependencies_ready": true,
  "required_dependencies_healthy": true,
  "status": "healthy",
  "components": [
    {
      "name": "database",
      "status": "healthy",
      "required": true,
      "detail": "Relational database connection verified.",
      "latency_ms": 1.4
    }
  ]
}
```

### Interactive OpenAPI Documentation
- Swagger UI: `GET /docs`
- ReDoc: `GET /redoc`
- OpenAPI Schema JSON: `GET /api/v1/openapi.json`

---

## 3. WebSocket Architecture (`WS /ws/v1/events` — Draft)

> [!NOTE]
> The WebSocket transport and `EventBus` adapter will be activated in Milestone 2+; the message envelope (`WebSocketEventEnvelope[T]`) and channel/event enums (`WebSocketChannel`, `WebSocketEventType`) are already defined in `domain/api.py` and `domain/enums.py`.

### Connection & Subscription
- **Endpoint:** `ws://<host>:<port>/ws/v1/events?channels=event_processing,agent_execution,incident_updates,containment_approvals`
- **Heartbeat:** Server sends periodic ping frames; clients support automatic reconnect with `last_sequence_no` for missed-event catch-up (via REST query fallback).

### Supported Channels & Event Types
| Channel | Event Types | Purpose |
| --- | --- | --- |
| `event_processing` | `event.ingested`, `event.normalized` | Live ingestion stream & OCSF standardization notifications |
| `agent_execution` | `agent.stage_started`, `agent.stage_completed`, `agent.routed` | Live LangGraph node transitions & conditional routing decisions |
| `incident_updates` | `incident.created`, `incident.updated`, `verification.completed` | Incident severity/status updates, Evidence Map additions, and response verification |
| `containment_approvals` | `approval.requested`, `approval.decided`, `containment.executed` | Urgent HITL approval notifications and simulation execution status |

### Message Envelope (`WebSocketEventEnvelope[T]`)
```json
{
  "event_id": "wse-0001",
  "event_type": "approval.requested",
  "channel": "containment_approvals",
  "incident_id": "inc-001",
  "correlation_id": "corr-abc",
  "sequence_no": 42,
  "timestamp": "2026-12-03T10:15:00Z",
  "payload": {
    "action_id": "act-001",
    "action_type": "isolate_host_sim",
    "risk_score": 74.5,
    "risk_tier": "high",
    "requires_human_approval": true
  }
}
```

---

## 4. Implemented Persistent Incident & Report REST Endpoints (Milestone 6A)

All incident and report endpoints require an authenticated principal resolved via `get_current_principal` (fail-closed `401 AUTHENTICATION_REQUIRED` when no verified server-side auth provider or FastAPI dependency override is configured; forged client headers are never trusted) and enforce `_SCOPE_HIERARCHY` plus per-incident IDOR authorization checks (`403 AUTHORIZATION_FAILED` with a committed `AUTHORIZATION_FAILED` audit record).

- `GET /api/v1/incidents`: Paginated list (`page`, `page_size <= 200`, `severity`, `status`, `from`, `to`, `sort_by`, `sort_order`), scoped strictly to caller entitlements.
- `GET /api/v1/incidents/{incident_id}`: Full persisted incident details including grouped Evidence Map references (`observed_fact`, `inferred_correlation`, `contextual_knowledge`), affected assets, and append-only workflow history transitions.
- `GET /api/v1/incidents/{incident_id}/reports`: Optional `?language=en|ml` filter returning versioned bilingual report summaries and `latest_versions_by_language`.
- `GET /api/v1/incidents/{incident_id}/approvals`: Read-only containment approval requests and human/policy decision metadata for the incident.
- `GET /api/v1/reports/{report_id}`: Full versioned EN or ML report detail; records a committed `REPORT_ACCESSED` audit log entry.
- `GET /api/v1/reports/{report_id}/evidence`: Sanitized Evidence Map metadata (provenance, timestamps, confidence, claim linkage, and redacted metadata; secrets and raw unredacted payloads are stripped); records a committed `REPORT_ACCESSED` audit log entry.

---

## 5. Remaining Planned REST Endpoints (Milestone 6B+ — Draft)

> [!NOTE]
> The React + TypeScript frontend is developed separately. Endpoints below represent remaining draft contracts and must not be treated as final until implemented in later milestones.

| Frontend Page | Method & Path (Draft) | Purpose |
| --- | --- | --- |
| **Overview Dashboard** | `GET /api/v1/overview/metrics` | Alert volume, active incidents, TTR, linkage/citation metrics, pending approvals |
| **Security Alerts** | `GET /api/v1/alerts`, `POST /api/v1/alerts/ingest` | Filterable/paginated OCSF alerts (`severity`, `data_origin`, `from`, `to`) |
| **Threat Investigation** | `POST /api/v1/incidents/{id}/investigate` | Manual LangGraph investigation trigger |
| **AI Agents** | `GET /api/v1/agents/runs`, `GET /api/v1/agents/config` | Conditional routing traces, hypothesis outputs, model configuration (non-secret) |
| **Network Topology** | `GET /api/v1/topology/graph`, `GET /api/v1/topology/paths` | Neo4j nodes/edges, BFS dependency blast radius, DFS attack paths |
| **Containment & HITL** | `POST /api/v1/containment/{id}/approve`, `POST /api/v1/containment/{id}/reject`, `POST /api/v1/containment/{id}/rollback`, `GET /api/v1/containment/{id}/verification` | Human approval gate, execution history, rollback, verification outcome |
| **Audit Logs** | `GET /api/v1/audit-logs` | Scope-controlled append-only audit logs |
| **Settings** | `GET /api/v1/settings/runtime` | Read-only safe runtime parameters & safety policy status (secrets masked) |
