# RESILINET-SOC Backend Architecture

## 1. Project Foundation & Primary Sources

RESILINET-SOC (*Autonomous Multi-Agent Threat Triage & Incident Containment Framework*) extends the multi-agent architecture proposed in:

- **Primary Research Paper:** S. Sheikhi, P. Kostakos, and L. Lovén, *"Cognitive SOC: Evidence-Backed Narrative Generation for Security Operations with Multi-Agent LLM Architecture"*, IEEE International Conference on Big Data (IEEE BigData 2025), pp. 7027–7036.
- **Primary Project Specification:** *RESILINET-SOC Project Report* (B.Tech CSE, Sree Buddha College of Engineering / APJ Abdul Kalam Technological University, Nov 2026).

### Research Grounding & Extensions
From *Cognitive SOC*:
- Specialized analytical roles (`TriageAgent`, `EnrichmentAgent`, `StoryWeaverAgent`) operating over a centralized **Evidence Map** $M$.
- Strict triage constraints: enumerated severity (`critical | high | medium | low | info`), 2–3 testable hypotheses with confidence `[0.0, 1.0]`, hypothesis filtering below $\theta_{\min}$, and structured `evidence_refs`.
- Threat-intelligence enrichment extensions: MITRE ATT&CK mapping, curated Sigma rule matching, and deterministic `port -> service -> CVE` lookup.
- Claim extraction and citation verification (Algorithm 1): unsupported claims are explicitly detected and marked; narratives exceeding hallucination threshold $\tau_{\max}$ trigger stricter regeneration; tiered citations distinguish `primary`, `secondary`, and `contextual_observation`.

RESILINET-SOC extends *Cognitive SOC* with:
1. Apache Kafka + OCSF standardized ingestion supporting simulated attack logs and CIC-IDS2017.
2. Conditional LangGraph orchestration with local Ollama inference for privacy.
3. ChromaDB RAG retrieval using embedding cosine similarity.
4. Neo4j network asset graph exploration via bounded BFS and DFS.
5. Transparent mathematical blast-radius risk assessment (engineering baseline).
6. Deterministic containment policy evaluation separated from LLM reasoning, with human-in-the-loop (HITL) approval for non-low risk.
7. Post-containment response verification and append-only tamper-evident audit records.
8. Bilingual incident reports in English (`en`) and Malayalam (`ml`).

---

## 2. Conditional LangGraph Multi-Agent Workflow

Rather than forcing every event unconditionally through every agent, the LangGraph `StateGraph` routes dynamically based on event severity, hypothesis support, and network context (`LangGraphRouteDecision`):

```mermaid
flowchart TD
    Ingest["Kafka / CIC-IDS2017 / Sim -> OCSF"] --> EvMap["Central Evidence Map M"]
    Ingest --> Triage["Detection / Triage Agent (Ollama)"]

    Triage -->|"Low / Benign / Below Support Threshold"| Close["Lightweight Summary & Audit"]
    Triage -->|"Suspicious / Medium+ Severity"| Correlate["Correlation Agent"]

    Correlate -->|"Single-Event or Grouped Incident"| Enrich["Threat Intel & Modular Enrichment (MITRE / Sigma / CVE / ChromaDB)"]
    Enrich -.-> EvMap

    Enrich -->|"Host / Network Lateral Context Needed"| Investigate["Investigation Agent (Neo4j BFS / DFS)"]
    Enrich -->|"Pure Host / Signature Alert"| Risk["Mathematical Blast-Radius Engine"]
    Investigate --> Risk
    Investigate -.-> EvMap

    Risk --> Policy["Deterministic Containment Policy Gate (Non-LLM)"]
    Policy -->|"Low Risk & Allowlisted (Simulation)"| Execute["Simulated Containment Executor"]
    Policy -->|"Medium / High / Critical"| HITL["Human Approval Queue (WebSocket Alert)"]
    HITL -->|Approved| Execute

    Execute --> Verify["Response Verification Engine"]
    Verify -.-> EvMap
    Verify --> Report["Reporting Agent (Validator + EN -> ML)"]
    Report -->|"Hallucination Rate > tau_max"| Report
    Report -->|"Validated"| Audit["Append-Only Hash-Chained Audit Log"]
```

---

## 3. Centralized Evidence Map & Provenance Model

The **Evidence Map** (`evidence/`) is the single provenance-preserving authority across ingestion, enrichment, graph analysis, verification, and narrative generation:

- **Immutable Artifacts (`EvidenceItem`, `frozen=True`):** Every artifact stores a stable `evidence_id`, `source_type`, `source_ref`, `event_id`/`incident_id`, `content` + optional `content_sha256`, `confidence`, `reliability`, `provenance`, `data_origin` (`simulated`, `cic_ids2017`, `live_telemetry`), and UTC `created_at`.
- **Bidirectional Claim Associations (`EvidenceClaimLink` & `associated_claim_ids`):** Links `evidence_id <-> claim_id` with explicit `[source:id]` citation tags and `CitationTier`.
- **Unsupported Claim Guardrail:** `Claim` rejects `status=supported` when `citations` is empty. Unsupported LLM statements are explicitly surfaced (`ClaimVerificationStatus.UNSUPPORTED`), never silently presented as verified fact.

---

## 4. Modular Threat-Intelligence Enrichment Extensions

Inspired by *Cognitive SOC* (Section III-A & III-D), threat-intelligence enrichment is isolated in `enrichment/` as pluggable, optional adapters rather than hardcoded inside LangGraph prompts:
- **MITRE ATT&CK Mapper (`mitre_mapper.py`):** Maps behaviors to `Txxxx(.xxx)` techniques with local JSON caching and built-in fallback. Match scores are explicitly tagged as `heuristic_uncalibrated` (`matched_signals_over_rule_signals`) along with matched signals, rule ID, and source provenance.
- **Curated Sigma Rule Matcher (`sigma_matcher.py`, `sigma:{rule_id}`):** Evaluates OCSF fields against pluggable Sigma rule definitions, documenting match ratios as `heuristic_uncalibrated` (`matched_conditions_over_total_rule_conditions`) with matched fields and rule IDs preserved.
- **Deterministic Port -> Service -> CVE Resolver (`port_cve_resolver.py`, `cve:{cve_id}`):** Maps observed network services/ports to catalog CVE metadata. Port-to-service-to-CVE outputs remain strictly **contextual intelligence** (`product_version_verified=False`, `applicability_status="contextual_port_only"`) — a port number alone never establishes a confirmed vulnerability unless product/version evidence verifies applicability.
- **RAG Integration (`knowledge/`):** ChromaDB cosine similarity retrieval supplements enrichment with indexed playbooks/advisories registered as contextual `EvidenceItem` records (`is_event_proof=False`), never treated as proof that an event occurred.

---

## 4A. Neo4j Network Graph & Bounded Traversal (`graph/`)

The network graph models topology and incident impact across five typed node labels (`Asset`, `IPAddress`, `Device`, `Service`, `Incident`) and five directed relationship types (`HAS_IP`, `RUNS_SERVICE`, `CONNECTED_TO`, `DEPENDS_ON`, `AFFECTS`):
- **Provenance Preservation:** Every node and edge retains `source_evidence_ids`, `provenance`, `data_origin`, and observation timestamps (`observed_at`, `first_seen_at`, `last_seen_at`). Duplicate edge upserts merge by `(source_node_id, target_node_id, relationship_type)` while unioning evidence references.
- **Bounded Traversal Guardrails:** Both BFS dependency reachability and DFS attack-path enumeration enforce configurable maximum depth (`NEO4J_MAX_BFS_DEPTH`, `NEO4J_MAX_DFS_DEPTH`), maximum path count (`NEO4J_MAX_PATH_RESULTS`), maximum visited nodes, explicit cycle protection (`visited` set in BFS, `on_current_path` in DFS), and temporal window constraints (`window_start` / `window_end`, defaulting via `NEO4J_DEFAULT_TIME_WINDOW_HOURS`).
- **Evidence Registration:** Every BFS reachability result and DFS attack-path finding is registered into the centralized Evidence Map (`evidence_items`) via `SqlAlchemyEvidenceMapRepository` preserving all traversed node/edge source evidence references.

---

## 5. Separation of Containment Policy from LLM Reasoning (`containment/` & `verification/`)

LLM agents may emit `AdvisoryActionRecommendation` objects (`advisory_only=True`), which carry suggested targets and rationale for analyst review, **but have zero execution authority**.

All containment decisions pass through a deterministic pipeline strictly decoupled from LLM reasoning:
1. **Deterministic Policy Gate (`ContainmentPolicyEvaluator`):** Evaluates `BlastRadiusAssessment` (`score`, `risk_tier`) and `AdvisoryActionRecommendation` against `SafetySettings`, `RiskSettings`, action allowlist (`DEFAULT_SIMULATION_ALLOWLIST`), target identity regex/scope rules, and Milestone 5A production block (`ContainmentExecutionMode.PRODUCTION` disabled), returning `PolicyOutcome` (`allowed`, `denied`, `requires_human_approval`) with explicit `reason_codes`, `policy_version`, and `evaluated_input_refs`.
2. **Human Approval Workflow (`HumanApprovalService`):** Enforces `pending -> approved | rejected | expired` state transitions strictly bound via SHA-256 `binding_digest` to `(incident_id, action_type, target_asset_id, risk_assessment_id, policy_decision_id, execution_mode)`. Any post-request action/target change, replay, TTL expiration, or non-human actor is rejected. Non-low risk (`medium`, `high`, `critical`) always requires human approval regardless of LLM rationale.
3. **Simulation Containment (`SimulationContainmentAdapter`):** Executes dry-run simulation only over allowlisted `ContainmentActionType` operations (`os_command_executed=False`), protected by idempotency keys and database uniqueness constraints.
4. **Outcome Verification (`ContainmentOutcomeVerifier` / `ResponseVerificationService`):** Compares simulated outcomes against expected target post-states (`VERIFIED`, `FAILED`, `INCONCLUSIVE`), preserving originating `risk_assessment_id` and `source_graph_evidence_ids` across Evidence Map items (`policy_decision`, `approval_decision`, `containment`, `verification`) and hash-chained audit records.

---

## 6. Mathematical Blast-Radius Formula (`resilinet-baseline-v1.0`)

> [!IMPORTANT]
> Neither the *Cognitive SOC* (IEEE BigData 2025) paper nor the RESILINET-SOC project report specifies this mathematical equation, weights, or numeric thresholds. The model below (`resilinet-baseline-v1.0`) is a **configurable engineering baseline** designed for RESILINET-SOC — not research-derived or statistically validated constants — and is configurable via `RISK_*` environment settings. Every risk calculation finding is registered through the centralized Evidence Map interface (`EvidenceSourceType.RISK_SCORE`).

$$\text{BR\_Score} = 100 \times \left( w_A \cdot A + w_D \cdot D + w_S \cdot S + w_O \cdot O \right) \times M_{\text{sev}}$$

Where (over deduplicated affected assets $V_{\text{aff}}$):
- $A = 0.70 \cdot \max_{v \in V_{\text{aff}}}\left(\frac{\text{imp}(v)}{1 + 0.25 \cdot \text{hop}(v)}\right) + 0.30 \cdot \text{mean}(\text{imp}) \in [0, 1]$: Hop-weighted peak + mean importance of unique affected assets.
- $D = \min\left(1.0, \frac{\text{unique\_reachable\_dependencies}}{\text{total\_graph\_assets}}\right) \in [0, 1]$: Unique network dependency reachability ratio from bounded BFS/DFS.
- $S = 0.70 \cdot \max_{v \in V_{\text{aff}}}(\text{svc\_crit}(v)) + 0.30 \cdot \text{mean}(\text{svc\_crit}) \in [0, 1]$: Service criticality across impacted/linked services (applying an explicit `0.50` conservative warning default when service metadata is missing rather than zeroing risk).
- $O \in [0, 1]$: Operational disruption impact factor of the candidate containment action.
- $M_{\text{sev}} \in [0.5, 1.0]$: Detection severity/confidence multiplier.
- **Baseline Default Weights** (validated to sum to `1.0`): $w_A = 0.30$, $w_D = 0.25$, $w_S = 0.25$, $w_O = 0.20$.
- **Baseline Default Thresholds:** `LOW` (`< 30.0`), `MEDIUM` (`30.0–59.9999`), `HIGH` (`60.0–79.9999`), `CRITICAL` (`>= 80.0`).

---

## 7. WebSocket Architecture (`WS /ws/v1/events`)

Real-time updates for the React + TypeScript dashboard are decoupled through an internal typed `EventBus` (in-memory `asyncio` queue for single-process dev; Redis Pub/Sub adapter for multi-worker deployment) emitting `WebSocketEventEnvelope[T]` messages:

- **Channels (`WebSocketChannel`):**
  1. `event_processing`: `event.ingested`, `event.normalized`
  2. `agent_execution`: `agent.stage_started`, `agent.stage_completed`, `agent.routed`
  3. `incident_updates`: `incident.created`, `incident.updated`, `verification.completed`
  4. `containment_approvals`: `approval.requested`, `approval.decided`, `containment.executed`
- **Resilience & Replay:** Monotonic `sequence_no`, optional channel subscription filter, periodic ping/pong heartbeats, and `correlation_id` / `incident_id` fields on every frame.

---

## 8. Persistence, Health Distinction & Append-Only Audit Integrity

- **Databases:** **SQLite (`aiosqlite`)** is used for zero-dependency local development and testing; **PostgreSQL (`asyncpg`)** is the intended persistent deployment database (configured via `DB_URL`).
- **Application vs. Dependency Availability:**
  - `GET /api/v1/health` reports **application liveness** (returns `200` whenever FastAPI can serve HTTP, independent of external infrastructure).
  - `GET /api/v1/health/ready` reports **infrastructure readiness**, returning `application_available` / `application_status` separately from `dependencies_ready`, `required_dependencies_healthy`, and per-component probes (`database`, `cache`, and enabled `kafka`, `ollama`, `chromadb`, `neo4j`). Required dependency failure yields HTTP `503` while still indicating whether the API process itself is alive.
- **Append-Only Audit Records (`audit/`):** A SQL table is **not** assumed inherently immutable. Audit persistence will enforce:
  1. Insert-and-read-only repository methods (no `update`/`delete` methods exposed).
  2. Sequential SHA-256 hash chaining (`previous_record_hash`, `record_hash`, `sequence_no`) on frozen `AuditRecord` entries to detect out-of-band tampering.
  3. PostgreSQL deployment privilege restrictions (`REVOKE UPDATE, DELETE`) plus `BEFORE UPDATE OR DELETE` trigger guards, paired with `access_scope` enforcement (`restricted_audit`, `soc_analyst`, `admin`) at the API layer.

---

## 9. Final Backend Folder Structure

```text
resilinet-soc/
├── pyproject.toml
├── uv.lock
├── .env.example
├── .gitignore
├── README.md
├── docker/
│   ├── docker-compose.yml
│   └── Dockerfile
├── docs/
│   ├── architecture.md
│   └── api-contracts.md
├── src/
│   └── resilinet_soc/
│       ├── __init__.py
│       ├── main.py
│       ├── core/
│       │   ├── __init__.py
│       │   ├── config.py
│       │   ├── exceptions.py
│       │   └── logging.py
│       ├── domain/
│       │   ├── __init__.py
│       │   ├── api.py
│       │   ├── audit.py
│       │   ├── containment.py
│       │   ├── enums.py
│       │   ├── evidence.py
│       │   ├── incident.py
│       │   ├── ocsf.py
│       │   └── risk.py
│       ├── api/
│       │   ├── __init__.py
│       │   ├── dependencies.py
│       │   ├── middleware.py
│       │   └── v1/
│       │       ├── __init__.py
│       │       ├── health.py
│       │       └── router.py
│       ├── infrastructure/
│       │   └── __init__.py
│       ├── ingestion/          # Module A (Milestone 2+)
│       ├── agents/             # Module B - Conditional LangGraph (Milestone 2+)
│       ├── evidence/           # Module C - Evidence Map & Claim Validator (Milestone 2+)
│       ├── enrichment/         # Modular MITRE / Sigma / Port->CVE extensions (Milestone 2+)
│       ├── knowledge/          # Module D - ChromaDB cosine RAG (Milestone 2+)
│       ├── graph/              # Module E - Neo4j BFS/DFS (Milestone 2+)
│       ├── risk/               # Module F - Blast-Radius baseline scorer (Milestone 2+)
│       ├── containment/        # Module G - Policy evaluator & HITL sim (Milestone 2+)
│       ├── verification/       # Module H - Outcome verifier (Milestone 2+)
│       ├── reporting/          # Module I - EN/ML bilingual narrative (Milestone 2+)
│       └── audit/              # Module I - Hash-chained append-only audit (Milestone 2+)
└── tests/
    ├── __init__.py
    ├── conftest.py
    ├── unit/
    │   ├── __init__.py
    │   ├── test_config.py
    │   ├── test_domain_models.py
    │   └── test_exceptions_and_logging.py
    └── integration/
        ├── __init__.py
        └── test_health_api.py
```

---

## 10. Milestone 1 Boundary

Milestone 1 is strictly scoped to **project foundation, configuration, domain models, FastAPI setup, health/readiness distinction, architecture & API documentation, and tests**. Full AI workflows, Kafka consumers, RAG/Neo4j queries, and containment execution are intentionally deferred to subsequent milestones.
