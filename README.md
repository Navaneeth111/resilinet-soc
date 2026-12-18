# RESILINET-SOC

**Autonomous Multi-Agent Threat Triage & Incident Containment Framework**

RESILINET-SOC extends the centralized **Evidence Map** and evidence-backed narrative model from *Cognitive SOC* (Sheikhi et al., IEEE BigData 2025) with OCSF normalization, modular threat-intelligence enrichment, bounded network graph exploration, deterministic blast-radius scoring, non-LLM containment policy gating with human-in-the-loop (HITL) approval, bilingual English/Malayalam reporting, append-only hash-chained audit logging, and an authenticated React/TypeScript SOC console.

---

## Directory Structure

```text
resilinet-soc/
├── backend/
│   ├── alembic/                    # Alembic migrations (0001..0005)
│   ├── artifacts/                  # Generated M6B evaluation artifacts (synthetic baseline)
│   ├── data/                       # Runtime SQLite database (local dev / E2E state)
│   ├── docker/                     # Optional local infra compose & backend Dockerfile
│   ├── src/
│   │   └── resilinet_soc/          # FastAPI backend, domain models, services, adapters
│   ├── tests/                      # Unit & integration test suites
│   ├── .env.example                # Backend environment configuration template
│   ├── .gitignore
│   ├── alembic.ini                 # Alembic config (expects CWD = backend/)
│   ├── pyproject.toml              # Python project & ruff/mypy/pytest config
│   ├── README.md                   # Backend module quickstart
│   └── uv.lock                     # Locked Python dependency versions
├── frontend/
│   ├── src/                        # React 18 + TypeScript + Vite SOC console
│   ├── .env.example                # Frontend environment configuration template
│   ├── .gitignore
│   ├── components.json             # UI component configuration
│   ├── index.html
│   ├── package.json                # Node scripts & pinned package versions
│   ├── package-lock.json           # Locked npm dependency tree
│   ├── postcss.config.js
│   ├── tailwind.config.ts
│   ├── tsconfig.json
│   ├── tsconfig.app.json
│   ├── tsconfig.node.json
│   └── vite.config.ts              # Dev server + same-origin /api and /ws proxy
├── docs/
│   ├── architecture/
│   │   ├── architecture.md         # System & domain architecture reference
│   │   └── api-contracts.md        # REST API & WebSocket contract reference
│   ├── integration/
│   │   └── M7A_FRONTEND_BACKEND_INTEGRATION_ASSESSMENT.md
│   ├── project-report/
│   │   └── RESILINET-SOC_Project_Report.pdf
│   └── research/
│       └── Cognitive_SOC_IEEE_BigData_2025.pdf
└── README.md
```

---

## Architecture Overview

### Backend (`backend/src/resilinet_soc/`)
- **Ingestion & Normalization (`ingestion/`)**: Apache Kafka consumer abstractions, CIC-IDS2017 CSV adapter, simulated event adapter, and OCSF normalization preserving raw payload references cleanly.
- **Persistent Evidence Map (`evidence/`)**: Immutable `EvidenceItem` and bidirectional `EvidenceClaimLink` storage (`observed_fact`, `inferred_correlation`, `contextual_knowledge`) with Algorithm 1 citation verification and unsupported-claim detection.
- **Modular Enrichment & RAG (`enrichment/`, `knowledge/`)**: Heuristic MITRE ATT&CK mapping (local cache/fallback), curated Sigma matching, contextual port-to-service-to-CVE lookup (`product_version_verified=False` unless verified), and optional ChromaDB cosine RAG retrieval (`is_event_proof=False`).
- **Topology & Risk (`graph/`, `risk/`)**: Neo4j adapter + in-memory graph adapter with bounded BFS dependency reachability and DFS attack-path enumeration feeding a configurable mathematical blast-radius engine (`resilinet-baseline-v1.0`).
- **Containment, Approval & Verification (`containment/`, `verification/`)**: Deterministic `ContainmentPolicyEvaluator` strictly separated from LLM advisory recommendations, human approval state binding, simulation-only containment executor, and outcome verification.
- **Conditional Orchestration & Bilingual Reporting (`agents/`, `llm/`, `reporting/`)**: Five-role workflow (`DetectionTriageAgent`, `CorrelationAgent`, `ThreatIntelligenceAgent`, `InvestigationAgent`, narrative reporting), Ollama client + deterministic fake adapter, English reports, and parity-checked Malayalam translation.
- **Persistence, Security & Realtime (`infrastructure/`, `audit/`, `auth/`, `api/`, `events/`)**: SQLAlchemy 2.0 async persistence + Alembic, SHA-256 hash-chained append-only audit log, HttpOnly session cookie + HMAC CSRF protection + scrypt hashing + login throttling, secured REST endpoints (`/api/v1/*`), and authenticated `WS /ws/v1/events`.

### Frontend (`frontend/src/`)
- Explicit `VITE_DATA_PROVIDER_MODE` selector supporting only `live` or `mock` (missing or invalid values render a configuration error rather than silently falling back).
- Cookie + CSRF authenticated session management via `AuthContext`, protected routes with strict internal-path redirect validation, and fail-closed `logout_unconfirmed` handling if server-side revocation cannot be confirmed.
- Live backend integration for `/incidents`, `/investigation`, `/reports` (English/Malayalam switching and sanitized evidence metadata), and cookie-authenticated `SocWebSocketClient` reconciliation (`event.ingested`, `incident.created`, `agent.stage_completed`, `report.generated`, `incident.updated`).

---

## Environment Configuration Requirements

Never commit `.env`, `.env.local`, database files, session secrets, or credentials.

### Backend (`backend/.env` from `backend/.env.example`)
- **Application**: `APP_HOST=127.0.0.1`, `APP_PORT=8000`, `APP_API_PREFIX=/api/v1`, `APP_CORS_ORIGINS=["http://localhost:5173","http://127.0.0.1:5173"]` (wildcard origins are rejected).
- **Database**: `DB_URL=sqlite+aiosqlite:///./data/resilinet_soc.db` (relative to `backend/`, or set to your local SQLite/PostgreSQL URL).
- **Authentication**: Set `AUTH_ENABLED=true` and provide a strong random 32+ character `AUTH_SESSION_SECRET` when serving live UI authentication; auth fails closed (`AUTH_ENABLED=false` rejects protected endpoints with `401`).
- **Safety Guardrails**: `SAFETY_CONTAINMENT_MODE=simulation`, `SAFETY_ALLOW_PRODUCTION_EXECUTION=false`, `SAFETY_ALLOW_ARBITRARY_LLM_COMMANDS=false`.
- **Optional Subsystems** (disabled by default in `.env.example`): `KAFKA_ENABLED=false`, `OLLAMA_ENABLED=false`, `CHROMA_ENABLED=false`, `NEO4J_ENABLED=false`.

### Frontend (`frontend/.env.local` from `frontend/.env.example`)
- `VITE_DATA_PROVIDER_MODE`: Required — set to `live` (requires running backend with `AUTH_ENABLED=true`) or `mock` (standalone demo UI with banner disclosure).
- `VITE_API_PROXY_TARGET=http://127.0.0.1:8000` and `VITE_WS_PROXY_TARGET=ws://127.0.0.1:8000`: Vite dev proxy targets used so `/api` and `/ws` share `http://localhost:5173` for HttpOnly session and CSRF cookies.
- `VITE_API_BASE_URL=` and `VITE_WS_BASE_URL=`: Keep empty in local Vite development to route via same-origin proxy.

---

## Setup Instructions

All backend commands must be executed from `backend/` (`alembic.ini` and relative `./data/` paths resolve against `backend/`). All frontend commands must be executed from `frontend/`.

### Backend Setup (`backend/`)
1. Sync locked Python dependencies:
   ```powershell
   cd backend
   uv sync --locked --group dev
   ```
2. Create `backend/.env` from `backend/.env.example` (if not already present) and configure `AUTH_SESSION_SECRET` / `AUTH_ENABLED` as needed without committing secrets.
3. Verify or apply database migrations (latest schema head: `0005_auth_users_sessions`):
   ```powershell
   .\.venv\Scripts\python.exe -m alembic current
   .\.venv\Scripts\python.exe -m alembic heads
   # To initialize a fresh database:
   .\.venv\Scripts\python.exe -m alembic upgrade head
   ```

### Frontend Setup (`frontend/`)
1. Install locked Node dependencies from `package-lock.json`:
   ```powershell
   cd frontend
   npm ci
   ```
2. Create `frontend/.env.local` from `frontend/.env.example` and set `VITE_DATA_PROVIDER_MODE=live` (with running backend) or `mock`.

---

## Running Locally

Start backend and frontend in separate terminals:

```powershell
# Terminal 1 — Backend API & WebSocket server (127.0.0.1:8000)
cd backend
.\.venv\Scripts\python.exe -m uvicorn resilinet_soc.main:app --host 127.0.0.1 --port 8000
```

```powershell
# Terminal 2 — Frontend Vite dev server (localhost:5173, proxies /api and /ws -> 127.0.0.1:8000)
cd frontend
npm run dev
```

Available backend URLs:
- Liveness: `http://127.0.0.1:8000/api/v1/health`
- Readiness: `http://127.0.0.1:8000/api/v1/health/ready`
- Swagger UI: `http://127.0.0.1:8000/docs`
- WebSocket stream: `ws://127.0.0.1:8000/ws/v1/events`

---

## Testing & Verification Commands

### Backend (`cd backend`)
```powershell
.\.venv\Scripts\python.exe -m ruff check src tests
.\.venv\Scripts\python.exe -m mypy src
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe -m alembic current
.\.venv\Scripts\python.exe -m alembic heads
```

### Frontend (`cd frontend`)
```powershell
npm run typecheck
npm test
npm run build
```

---

## Important Notes: Offline Adapters & Unverified Live Integrations

- **Offline / Simulated Adapters**: Automated backend verification and M7B E2E verification use `SimulatedEventAdapter`, deterministic offline LLM outputs (`FakeLlmClient`), `InMemoryGraphAdapter`, in-memory vector retrieval, and simulation-only containment (`SAFETY_ALLOW_PRODUCTION_EXECUTION=false`).
- **Unverified Live External Integrations**: Live Apache Kafka clusters, live Ollama inference servers, live Neo4j Bolt databases, live ChromaDB servers, and real CIC-IDS2017 CSV capture datasets have **not** been connected or empirically benchmarked in this environment (`backend/artifacts/evaluation/m6b-baseline-eval/` documents synthetic CIC-IDS2017-schema harness validation only).
- **Live Frontend Route Scope**: In `VITE_DATA_PROVIDER_MODE=live`, `/incidents`, `/investigation`, and `/reports` integrate with verified backend endpoints (`GET /api/v1/incidents*`, `GET /api/v1/reports*`, `GET /api/v1/health*`, `POST /api/v1/auth/*`, `WS /ws/v1/events`), while `/alerts`, `/agents`, and `/topology` display explicit unimplemented-endpoint notices without falling back to mock data. Containment approval actions in the UI remain read-only.
