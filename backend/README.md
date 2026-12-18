# RESILINET-SOC Backend

**RESILINET-SOC: Autonomous Multi-Agent Threat Triage & Incident Containment Framework**

Backend foundation built in Python 3.13+ extending *"Cognitive SOC: Evidence-Backed Narrative Generation for Security Operations with Multi-Agent LLM Architecture"* (IEEE BigData 2025) with LangGraph orchestration, Ollama local inference, Apache Kafka + OCSF ingestion, ChromaDB RAG, Neo4j network graph analysis (BFS/DFS), mathematical blast-radius risk scoring, human-gated containment, response verification, audit logging, and bilingual (English & Malayalam) reporting.

## Prerequisites

- **Python** `>= 3.13`
- **uv** (`>= 0.11`) for dependency management and reproducible virtual environments
- *(Optional for Milestones 2+)* Docker / Docker Compose for PostgreSQL, Redis, Apache Kafka, Neo4j, ChromaDB, and Ollama

## Quickstart (Milestones 1–2)

1. Navigate to the project directory:
   ```powershell
   cd C:\Users\navan\OneDrive\Desktop\resilinet-soc\backend
   ```

2. Create a local environment file from the template:
   ```powershell
   Copy-Item .env.example .env
   ```

3. Install runtime and development dependencies using `uv`:
   ```powershell
   uv sync --group dev
   ```
   *(Optional AI & external database drivers for later milestones can be installed with `uv sync --group dev --extra all`.)*

4. Apply database migrations (SQLite local dev by default; supports `postgresql+asyncpg://...` via `DB_URL`):
   ```powershell
   uv run alembic upgrade head
   ```

5. Run the FastAPI development server:
   ```powershell
   uv run uvicorn resilinet_soc.main:app --reload --host 127.0.0.1 --port 8000
   ```

6. Verify health endpoints and interactive API docs:
   - Liveness: `http://127.0.0.1:8000/api/v1/health`
   - Readiness: `http://127.0.0.1:8000/api/v1/health/ready`
   - Swagger UI: `http://127.0.0.1:8000/docs`
   - OpenAPI JSON: `http://127.0.0.1:8000/api/v1/openapi.json`

## Testing & Code Quality

```powershell
# Run all unit and integration tests
uv run pytest

# Run with coverage report
uv run pytest --cov=resilinet_soc --cov-report=term-missing

# Lint & formatting checks
uv run ruff check .

# Strict static type checking
uv run mypy src
```

## Safety Guarantees

- **Simulation Default:** `SAFETY_CONTAINMENT_MODE=simulation` by default.
- **No Arbitrary LLM Commands:** `SAFETY_ALLOW_ARBITRARY_LLM_COMMANDS=true` is rejected at configuration validation time.
- **Human-in-the-Loop Gate:** Any containment action above `low` risk strictly requires explicit human analyst approval.

## Documentation

- [Backend Architecture](../docs/architecture/architecture.md)
- [API Contracts (Milestone 1 & Draft v1)](../docs/architecture/api-contracts.md)
